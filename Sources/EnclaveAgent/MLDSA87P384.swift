import CryptoKit
import Foundation

/// A composite ML-DSA-87 and ECDSA P-384 key, served as `ssh-mldsa87-p384`.
public protocol MLDSA87P384Signer: KeySigner {
    /// Raw ML-DSA-87 public key, 2592 bytes.
    var mldsaPublicKey: Data { get }
    /// X9.63 uncompressed P-384 point, 97 bytes.
    var publicPoint: Data { get }
    /// Both halves over `mPrime` under one authentication: ML-DSA-87 with context `MLDSA87P384Key.label`, and DER ECDSA over SHA-384.
    func signHalves(_ mPrime: Data) throws -> (mldsa: Data, ecdsaDER: Data)
}

extension MLDSA87P384Signer {
    public var keyType: String { MLDSA87P384Key.keyType }

    public var publicKeyBlob: Data {
        get throws { try MLDSA87P384Key.publicKeyBlob(mldsa: mldsaPublicKey, point: publicPoint) }
    }

    public func sign(_ data: Data) throws -> Data {
        let halves = try signHalves(MLDSA87P384Key.messageRepresentative(data))
        return try MLDSA87P384Key.signatureBlob(mldsa: halves.mldsa, ecdsaDER: halves.ecdsaDER)
    }
}

/// `ssh-mldsa87-p384` encoding (draft-ietf-sshm-composite-sigs).
public enum MLDSA87P384Key {
    public static let keyType = "ssh-mldsa87-p384"
    public static let certType = "ssh-mldsa87-p384-cert"
    public static let label = Data("COMPSIG-MLDSA87-ECDSA-P384-SHA512".utf8)
    static let prefix = Data("CompositeAlgorithmSignatures2025".utf8)
    static let mldsaPublicKeySize = 2592
    static let mldsaSignatureSize = 4627

    /// Public key blob from the raw ML-DSA-87 key and the X9.63 uncompressed P-384 point.
    public static func publicKeyBlob(mldsa: Data, point: Data) throws -> Data {
        try checkKey(mldsa: mldsa, point: point)
        var w = WireWriter()
        w.string(keyType)
        w.string(keyField(mldsa: mldsa, point: point))
        return w.data
    }

    /// M' with an empty context.
    public static func messageRepresentative(_ message: Data) -> Data {
        prefix + label + Data([0]) + Data(SHA512.hash(data: message))
    }

    /// SSH signature blob from the ML-DSA-87 signature and a DER-encoded ECDSA signature.
    public static func signatureBlob(mldsa: Data, ecdsaDER: Data) throws -> Data {
        guard mldsa.count == mldsaSignatureSize else {
            throw WireError.malformed("expected a \(mldsaSignatureSize)-byte ML-DSA-87 signature, got \(mldsa.count) bytes")
        }
        let (r, s) = try P384Key.parseDERSignature(ecdsaDER)
        var inner = WireWriter()
        inner.raw(mldsa)
        inner.mpint(unsigned: r)
        inner.mpint(unsigned: s)
        var w = WireWriter()
        w.string(keyType)
        w.string(inner.data)
        return w.data
    }

    /// The ML-DSA key and P-384 point inside a public key blob.
    public static func components(inKeyBlob blob: Data) throws -> (mldsa: Data, point: Data) {
        var r = WireReader(blob)
        guard try r.text() == keyType else { throw WireError.malformed("not an \(keyType) key") }
        let parts = try components(inKeyField: r.string())
        guard r.isAtEnd else { throw WireError.malformed("trailing bytes after key") }
        return parts
    }

    /// Reads a certificate's composite key field and returns the plain public key blob.
    static func readCertificateKey(_ r: inout WireReader) throws -> Data {
        let (mldsa, point) = try components(inKeyField: r.string())
        return try publicKeyBlob(mldsa: mldsa, point: point)
    }

    /// `mldsa_pk || string Q`
    private static func keyField(mldsa: Data, point: Data) -> Data {
        var w = WireWriter()
        w.raw(mldsa)
        w.string(point)
        return w.data
    }

    private static func components(inKeyField field: Data) throws -> (mldsa: Data, point: Data) {
        let field = Data(field)
        guard field.count > mldsaPublicKeySize else { throw WireError.truncated }
        let mldsa = field.prefix(mldsaPublicKeySize)
        var r = WireReader(field.dropFirst(mldsaPublicKeySize))
        let point = try r.string()
        guard r.isAtEnd else { throw WireError.malformed("trailing bytes after P-384 point") }
        try checkKey(mldsa: mldsa, point: point)
        return (Data(mldsa), point)
    }

    private static func checkKey(mldsa: Data, point: Data) throws {
        guard mldsa.count == mldsaPublicKeySize else {
            throw WireError.malformed("expected a \(mldsaPublicKeySize)-byte ML-DSA-87 key, got \(mldsa.count) bytes")
        }
        guard point.count == 1 + 2 * P384Key.coordinateSize, point.first == 0x04 else {
            throw WireError.malformed("expected a 97-byte uncompressed P-384 point, got \(point.count) bytes")
        }
    }
}
