import Foundation

/// Signs with one key whose private half the agent never sees.
public protocol KeySigner: Sendable {
    /// SSH key type name, such as `ecdsa-sha2-nistp384`; must match the blob's leading string.
    var keyType: String { get }
    /// SSH public key blob.
    var publicKeyBlob: Data { get throws }
    /// SSH signature blob over `data`.
    func sign(_ data: Data) throws -> Data
}

/// ssh-agent protocol messages (draft-ietf-sshm-ssh-agent).
enum AgentMessage {
    static let failure: UInt8 = 5
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14
    static let `extension`: UInt8 = 27
}

public enum AgentError: Error, Equatable, CustomStringConvertible {
    case noKeys
    case duplicateLabel(String)
    case sameKey(String, String)

    public var description: String {
        switch self {
        case .noKeys: return "no keys to serve"
        case let .duplicateLabel(label): return "label \"\(label)\" is given more than once"
        case let .sameKey(a, b): return "labels \"\(a)\" and \"\(b)\" are the same key"
        }
    }
}

/// One key the agent serves, named by its label.
public struct AgentKey: Sendable {
    public let signer: any KeySigner
    public let comment: String
    public let blob: Data

    public init(signer: any KeySigner, comment: String) throws {
        self.signer = signer
        self.comment = comment
        blob = try signer.publicKeyBlob
    }

    public var authorizedKeysLine: String {
        Self.authorizedKeysLine(keyType: signer.keyType, blob: blob, comment: comment)
    }

    static func authorizedKeysLine(keyType: String, blob: Data, comment: String) -> String {
        "\(keyType) \(blob.base64EncodedString()) \(comment)"
    }
}

/// Answers ssh-agent requests for its keys and any certificates for them.
public final class Agent: Sendable {
    public let keys: [AgentKey]
    let certificates: @Sendable () -> [SSHCertificate]
    let now: @Sendable () -> Date
    let log: @Sendable (String) -> Void

    public init(
        keys: [AgentKey],
        certificates: @escaping @Sendable () -> [SSHCertificate] = { [] },
        now: @escaping @Sendable () -> Date = Date.init,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) throws {
        guard !keys.isEmpty else { throw AgentError.noKeys }
        for (i, key) in keys.enumerated() {
            for earlier in keys[..<i] {
                if earlier.comment == key.comment { throw AgentError.duplicateLabel(key.comment) }
                if earlier.blob == key.blob { throw AgentError.sameKey(earlier.comment, key.comment) }
            }
        }
        self.keys = keys
        self.certificates = certificates
        self.now = now
        self.log = log
    }

    public convenience init(
        signer: any KeySigner,
        comment: String,
        certificates: @escaping @Sendable () -> [SSHCertificate] = { [] },
        now: @escaping @Sendable () -> Date = Date.init,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) throws {
        try self.init(keys: [AgentKey(signer: signer, comment: comment)], certificates: certificates, now: now, log: log)
    }

    public var authorizedKeysLines: [String] { keys.map(\.authorizedKeysLine) }

    private func key(for cert: SSHCertificate) -> AgentKey? {
        keys.first { $0.blob == cert.publicKeyBlob }
    }

    /// Why `cert` isn't offered, or nil when it is.
    private func problem(with cert: SSHCertificate, at date: Date) -> String? {
        guard let key = key(for: cert) else { return "certificate for no served key" }
        return cert.invalidity(at: date).map { "certificate for \(key.comment) \($0)" }
    }

    /// Handles one request body (without its length prefix) and returns the reply body.
    public func handle(_ request: Data) -> Data {
        do {
            var r = WireReader(request)
            let type = try r.byte()
            switch type {
            case AgentMessage.requestIdentities:
                return identities()
            case AgentMessage.signRequest:
                let blob = try r.string()
                let data = try r.string()
                _ = try r.uint32() // flags
                return sign(blob: blob, data: data)
            case AgentMessage.extension:
                // ssh sends session-bind on every connection.
                return failure
            default:
                log("unsupported message \(type)")
                return failure
            }
        } catch {
            log("request failed: \(error)")
            return failure
        }
    }

    private var failure: Data { Data([AgentMessage.failure]) }

    private func identities() -> Data {
        let date = now()
        let loaded = certificates()
        var usable: [SSHCertificate] = [], problems: [String] = []
        for cert in loaded {
            if let problem = problem(with: cert, at: date) { problems.append(problem) } else { usable.append(cert) }
        }
        log((["listed keys: \(keys.count), certificates: \(usable.count) of \(loaded.count)"] + problems)
            .joined(separator: "; "))

        var w = WireWriter()
        w.byte(AgentMessage.identitiesAnswer)
        w.uint32(UInt32(keys.count + usable.count))
        for key in keys {
            w.string(key.blob)
            w.string(key.comment)
            for cert in usable where cert.publicKeyBlob == key.blob {
                w.string(cert.blob)
                w.string("\(key.comment) certificate")
            }
        }
        return w.data
    }

    /// The key named by `blob`, directly or through an offered certificate. Logs only labels and dates, because `blob` is client input.
    private func signingKey(for blob: Data) -> AgentKey? {
        if let key = keys.first(where: { $0.blob == blob }) { return key }
        guard let cert = try? SSHCertificate(blob: blob), let key = key(for: cert) else {
            log("refused to sign: unknown key")
            return nil
        }
        // The dates come from the client's copy, so say when the file doesn't have it.
        let problems = [
            cert.invalidity(at: now()),
            certificates().contains(cert) ? nil : "is not in the certificate file",
        ].compactMap { $0 }
        guard problems.isEmpty else {
            log("refused to sign: certificate for \(key.comment) \(problems.joined(separator: " and "))")
            return nil
        }
        return key
    }

    private func sign(blob: Data, data: Data) -> Data {
        guard let key = signingKey(for: blob) else { return failure }
        let sig: Data
        do {
            sig = try key.signer.sign(data)
        } catch {
            log("signing with \(key.comment) failed: \(error)")
            return failure
        }
        log("signed \(data.count) bytes with \(key.comment)")
        var w = WireWriter()
        w.byte(AgentMessage.signResponse)
        w.string(sig)
        return w.data
    }
}
