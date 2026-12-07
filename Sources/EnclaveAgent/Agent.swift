import Foundation

/// Signs with one P-384 key whose private half the agent never sees.
public protocol P384Signer: Sendable {
    /// X9.63 uncompressed public point.
    var publicPoint: Data { get }
    /// DER-encoded ECDSA signature over SHA-384 of `data`.
    func signDER(_ data: Data) throws -> Data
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
    public let signer: any P384Signer
    public let comment: String
    public let point: Data
    public let blob: Data

    public init(signer: any P384Signer, comment: String) throws {
        self.signer = signer
        self.comment = comment
        point = signer.publicPoint
        blob = try P384Key.publicKeyBlob(x963: point)
    }

    public var authorizedKeysLine: String {
        P384Key.authorizedKeysLine(blob: blob, comment: comment)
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
                if earlier.point == key.point { throw AgentError.sameKey(earlier.comment, key.comment) }
            }
        }
        self.keys = keys
        self.certificates = certificates
        self.now = now
        self.log = log
    }

    public convenience init(
        signer: any P384Signer,
        comment: String,
        certificates: @escaping @Sendable () -> [SSHCertificate] = { [] },
        now: @escaping @Sendable () -> Date = Date.init,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) throws {
        try self.init(keys: [AgentKey(signer: signer, comment: comment)], certificates: certificates, now: now, log: log)
    }

    public var authorizedKeysLines: [String] { keys.map(\.authorizedKeysLine) }

    /// Each key with its currently valid certificates.
    func offered() -> [(key: AgentKey, certs: [Data])] {
        let date = now()
        let valid = certificates().filter { $0.isValid(at: date) }
        return keys.map { key in (key, valid.filter { $0.publicPoint == key.point }.map(\.blob)) }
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
                return try sign(blob: blob, data: data)
            case AgentMessage.extension:
                log("unsupported extension \(try r.text())")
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
        let entries = offered()
        var w = WireWriter()
        w.byte(AgentMessage.identitiesAnswer)
        w.uint32(UInt32(entries.reduce(0) { $0 + 1 + $1.certs.count }))
        for (key, certs) in entries {
            w.string(key.blob)
            w.string(key.comment)
            for cert in certs {
                w.string(cert)
                w.string("\(key.comment) certificate")
            }
        }
        return w.data
    }

    private func sign(blob: Data, data: Data) throws -> Data {
        let key = keys.first { $0.blob == blob }
            ?? offered().first { $0.certs.contains(blob) }?.key
        guard let key else {
            log("sign request for an unknown key")
            return failure
        }
        let sig = try P384Key.signatureBlob(der: key.signer.signDER(data))
        log("signed \(data.count) bytes with \(key.comment)")
        var w = WireWriter()
        w.byte(AgentMessage.signResponse)
        w.string(sig)
        return w.data
    }
}
