import Foundation

/// An ECDSA P-384 key, served as `ecdsa-sha2-nistp384`.
public protocol P384Signer: KeySigner {
    /// X9.63 uncompressed public point.
    var publicPoint: Data { get }
    /// DER-encoded ECDSA signature over SHA-384 of `data`.
    func signDER(_ data: Data) throws -> Data
}

extension P384Signer {
    public var keyType: String { P384Key.keyType }

    public var publicKeyBlob: Data {
        get throws { try P384Key.publicKeyBlob(x963: publicPoint) }
    }

    public func sign(_ data: Data) throws -> Data {
        try P384Key.signatureBlob(der: signDER(data))
    }
}

/// `ecdsa-sha2-nistp384` key and signature encoding (RFC 5656).
public enum P384Key {
    public static let keyType = "ecdsa-sha2-nistp384"
    public static let certType = "ecdsa-sha2-nistp384-cert-v01@openssh.com"
    public static let curve = "nistp384"
    static let coordinateSize = 48

    /// Public key blob from an X9.63 uncompressed point (0x04 || X || Y).
    public static func publicKeyBlob(x963 point: Data) throws -> Data {
        guard point.count == 1 + 2 * coordinateSize, point.first == 0x04 else {
            throw WireError.malformed("expected a 97-byte uncompressed P-384 point, got \(point.count) bytes")
        }
        var w = WireWriter()
        w.string(keyType)
        w.string(curve)
        w.string(point)
        return w.data
    }

    /// SSH signature blob from a DER-encoded ECDSA signature.
    public static func signatureBlob(der: Data) throws -> Data {
        let (r, s) = try parseDERSignature(der)
        var inner = WireWriter()
        inner.mpint(unsigned: r)
        inner.mpint(unsigned: s)
        var w = WireWriter()
        w.string(keyType)
        w.string(inner.data)
        return w.data
    }

    /// The X9.63 point inside a P-384 public key blob.
    public static func point(inKeyBlob blob: Data) throws -> Data {
        var r = WireReader(blob)
        guard try r.text() == keyType else { throw WireError.malformed("not a P-384 key") }
        guard try r.text() == curve else { throw WireError.malformed("curve is not nistp384") }
        return try r.string()
    }

    /// Reads a certificate's curve and point and returns the plain public key blob.
    static func readCertificateKey(_ r: inout WireReader) throws -> Data {
        guard try r.text() == curve else { throw WireError.malformed("curve is not nistp384") }
        var w = WireWriter()
        w.string(keyType)
        w.string(curve)
        w.string(try r.string())
        return w.data
    }

    /// Decodes `SEQUENCE { INTEGER r, INTEGER s }` into unsigned magnitudes.
    static func parseDERSignature(_ der: Data) throws -> (Data, Data) {
        var p = DERParser(Data(der))
        var seq = DERParser(try p.element(tag: 0x30))
        guard p.isAtEnd else { throw WireError.malformed("trailing bytes after signature") }
        let r = try seq.element(tag: 0x02)
        let s = try seq.element(tag: 0x02)
        guard seq.isAtEnd else { throw WireError.malformed("extra fields in signature") }
        return (r, s)
    }
}

struct DERParser {
    private let data: Data
    private var offset = 0

    init(_ data: Data) { self.data = data }

    var isAtEnd: Bool { offset == data.count }

    mutating func element(tag: UInt8) throws -> Data {
        guard try next() == tag else { throw WireError.malformed("unexpected DER tag") }
        var length = Int(try next())
        if length & 0x80 != 0 {
            let n = length & 0x7f
            guard (1...2).contains(n) else { throw WireError.malformed("unsupported DER length") }
            length = 0
            for _ in 0..<n { length = length << 8 | Int(try next()) }
        }
        guard data.count - offset >= length else { throw WireError.truncated }
        defer { offset += length }
        return data.subdata(in: offset..<offset + length)
    }

    private mutating func next() throws -> UInt8 {
        guard offset < data.count else { throw WireError.truncated }
        defer { offset += 1 }
        return data[offset]
    }
}
