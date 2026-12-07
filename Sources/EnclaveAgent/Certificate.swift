import Foundation

/// A certificate type and the reader for its public key fields.
struct CertificateType: Sendable {
    let name: String
    /// Reads the key fields after the nonce and returns the plain public key blob.
    let readPublicKey: @Sendable (inout WireReader) throws -> Data
}

/// An OpenSSH certificate of a supported type (PROTOCOL.certkeys).
public struct SSHCertificate: Equatable, Sendable {
    // One entry per supported certificate type.
    static let supportedTypes: [CertificateType] = [
        CertificateType(name: P384Key.certType, readPublicKey: P384Key.readCertificateKey),
    ]

    static func supportedType(named name: some StringProtocol) -> CertificateType? {
        supportedTypes.first { $0.name == name }
    }

    public let blob: Data
    /// The certified key as a plain public key blob.
    public let publicKeyBlob: Data
    public let validAfter: UInt64
    public let validBefore: UInt64

    public init(blob: Data) throws {
        var r = WireReader(blob)
        guard let type = Self.supportedType(named: try r.text()) else {
            throw WireError.malformed("unsupported certificate type")
        }
        _ = try r.string() // nonce
        publicKeyBlob = try type.readPublicKey(&r)
        _ = try r.uint64() // serial
        _ = try r.uint32() // type
        _ = try r.string() // key id
        _ = try r.string() // principals
        validAfter = try r.uint64()
        validBefore = try r.uint64()
        _ = try r.string() // critical options
        _ = try r.string() // extensions
        _ = try r.string() // reserved
        _ = try r.string() // signature key
        _ = try r.string() // signature
        guard r.isAtEnd else { throw WireError.malformed("trailing bytes after certificate") }
        self.blob = blob
    }

    public func isValid(at date: Date) -> Bool {
        let t = date.timeIntervalSince1970
        guard t >= 0 else { return false }
        let now = UInt64(t)
        return validAfter <= now && now < validBefore
    }
}

/// Reads `<type> <base64> [comment]` lines, as in an OpenSSH `-cert.pub` file.
public func readCertificates(path: String) -> [SSHCertificate] {
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return [] }
    return text.split(whereSeparator: \.isNewline).compactMap { line in
        let fields = line.split(separator: " ")
        guard fields.count >= 2, SSHCertificate.supportedType(named: fields[0]) != nil,
              let blob = Data(base64Encoded: String(fields[1])) else { return nil }
        return try? SSHCertificate(blob: blob)
    }
}
