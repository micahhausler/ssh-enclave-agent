import Foundation

/// An `ecdsa-sha2-nistp384-cert-v01@openssh.com` certificate (PROTOCOL.certkeys).
public struct SSHCertificate: Equatable, Sendable {
    public let blob: Data
    public let publicPoint: Data
    public let validAfter: UInt64
    public let validBefore: UInt64

    public init(blob: Data) throws {
        var r = WireReader(blob)
        guard try r.text() == P384Key.certType else { throw WireError.malformed("not a P-384 certificate") }
        _ = try r.string() // nonce
        guard try r.text() == P384Key.curve else { throw WireError.malformed("curve is not nistp384") }
        publicPoint = try r.string()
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
        guard fields.count >= 2, fields[0] == P384Key.certType,
              let blob = Data(base64Encoded: String(fields[1])) else { return nil }
        return try? SSHCertificate(blob: blob)
    }
}
