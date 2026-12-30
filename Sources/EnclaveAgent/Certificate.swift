import Foundation

/// A certificate type and the reader for its public key fields.
struct CertificateType: Sendable {
    let name: String
    /// Reads the key fields after the nonce and returns the plain public key blob.
    let readPublicKey: @Sendable (inout WireReader) throws -> Data
}

/// An OpenSSH certificate of a supported type (PROTOCOL.certkeys).
public struct SSHCertificate: Equatable, Sendable {
    /// SSH2_CERT_TYPE_USER
    static let userType: UInt32 = 1

    // One entry per supported certificate type.
    static let supportedTypes: [CertificateType] = [
        CertificateType(name: P384Key.certType, readPublicKey: P384Key.readCertificateKey),
        CertificateType(name: MLDSA87P384Key.certType, readPublicKey: MLDSA87P384Key.readCertificateKey),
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
        guard try r.uint32() == Self.userType else { throw WireError.malformed("not a user certificate") }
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

    public func isValid(at date: Date) -> Bool { invalidity(at: date) == nil }

    /// Why the certificate isn't valid at `date`, or nil when it is.
    func invalidity(at date: Date) -> String? {
        let t = date.timeIntervalSince1970
        if t < 0 || UInt64(t) < validAfter { return "is not valid until \(Self.timestamp(validAfter))" }
        if UInt64(t) >= validBefore { return "expired at \(Self.timestamp(validBefore))" }
        return nil
    }

    private static func timestamp(_ seconds: UInt64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(Date.ISO8601FormatStyle())
    }
}

/// Reads `<type> <base64> [comment]` lines, as in an OpenSSH `-cert.pub` file.
/// Logs an unreadable file and the number of unusable lines, but no file contents.
public func readCertificates(path: String, log: (String) -> Void = { _ in }) -> [SSHCertificate] {
    let file: Data
    do {
        file = try Data(contentsOf: URL(fileURLWithPath: path))
    } catch {
        log("can't read \(path): \(error.localizedDescription)")
        return []
    }
    // Bytes, because a comment may not be UTF-8.
    let lines = file.split { $0 == UInt8(ascii: "\n") || $0 == UInt8(ascii: "\r") }
        .map { $0.split { $0 == UInt8(ascii: " ") || $0 == UInt8(ascii: "\t") } }
        .filter { !$0.isEmpty && $0[0].first != UInt8(ascii: "#") }
    let certs = lines.compactMap { fields -> SSHCertificate? in
        guard fields.count >= 2, SSHCertificate.supportedType(named: String(decoding: fields[0], as: UTF8.self)) != nil,
              let blob = Data(base64Encoded: fields[1]) else { return nil }
        return try? SSHCertificate(blob: blob)
    }
    if certs.count < lines.count {
        log("unusable certificate lines in \(path): \(lines.count - certs.count) of \(lines.count)")
    }
    return certs
}
