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

/// Answers ssh-agent requests for a single key and any certificates for it.
public final class Agent: Sendable {
    let signer: P384Signer
    let comment: String
    let keyBlob: Data
    let certificates: @Sendable () -> [SSHCertificate]
    let now: @Sendable () -> Date
    let log: @Sendable (String) -> Void

    public init(
        signer: P384Signer,
        comment: String,
        certificates: @escaping @Sendable () -> [SSHCertificate] = { [] },
        now: @escaping @Sendable () -> Date = Date.init,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) throws {
        self.signer = signer
        self.comment = comment
        keyBlob = try P384Key.publicKeyBlob(x963: signer.publicPoint)
        self.certificates = certificates
        self.now = now
        self.log = log
    }

    public var authorizedKeysLine: String {
        P384Key.authorizedKeysLine(blob: keyBlob, comment: comment)
    }

    /// Currently valid certificates for this agent's key.
    func matchingCertificates() -> [Data] {
        let date = now()
        return certificates()
            .filter { $0.publicPoint == signer.publicPoint && $0.isValid(at: date) }
            .map(\.blob)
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
        let certs = matchingCertificates()
        var w = WireWriter()
        w.byte(AgentMessage.identitiesAnswer)
        w.uint32(UInt32(1 + certs.count))
        w.string(keyBlob)
        w.string(comment)
        for cert in certs {
            w.string(cert)
            w.string("\(comment) certificate")
        }
        return w.data
    }

    private func sign(blob: Data, data: Data) throws -> Data {
        guard blob == keyBlob || matchingCertificates().contains(blob) else {
            log("sign request for an unknown key")
            return failure
        }
        let sig = try P384Key.signatureBlob(der: signer.signDER(data))
        log("signed \(data.count) bytes")
        var w = WireWriter()
        w.byte(AgentMessage.signResponse)
        w.string(sig)
        return w.data
    }
}
