import CryptoKit
import Foundation

@testable import EnclaveAgent

// Software keys stand in for the Secure Enclave, which CI runners lack.

struct SoftwareP384Signer: P384Signer {
    let key = P384.Signing.PrivateKey()

    var publicPoint: Data { key.publicKey.x963Representation }

    func signDER(_ data: Data) throws -> Data {
        try key.signature(for: data).derRepresentation
    }
}

@available(macOS 26, *)
struct SoftwareCompositeSigner: MLDSA87P384Signer {
    let mldsa = try! MLDSA87.PrivateKey()
    let ecdsa = P384.Signing.PrivateKey()

    var mldsaPublicKey: Data { mldsa.publicKey.rawRepresentation }
    var publicPoint: Data { ecdsa.publicKey.x963Representation }

    func signHalves(_ mPrime: Data) throws -> (mldsa: Data, ecdsaDER: Data) {
        (try mldsa.signature(for: mPrime, context: MLDSA87P384Key.label), try ecdsa.signature(for: mPrime).derRepresentation)
    }
}

let mldsaAvailable: Bool = {
    if #available(macOS 26, *) { return true }
    return false
}()

/// The ML-DSA-87 signature and ECDSA r and s in a composite signature blob.
func parseCompositeSignature(_ blob: Data) throws -> (mldsa: Data, r: Data, s: Data) {
    var sig = WireReader(blob)
    guard try sig.text() == MLDSA87P384Key.keyType else { throw WireError.malformed("wrong signature type") }
    let inner = try sig.string()
    guard sig.isAtEnd, inner.count > MLDSA87P384Key.mldsaSignatureSize else { throw WireError.malformed("bad composite signature") }
    var rs = WireReader(inner.dropFirst(MLDSA87P384Key.mldsaSignatureSize))
    let r = try rs.string(), s = try rs.string()
    guard rs.isAtEnd else { throw WireError.malformed("trailing bytes after s") }
    return (Data(inner.prefix(MLDSA87P384Key.mldsaSignatureSize)), r, s)
}

/// Fixed-width P-384 scalar from an mpint magnitude.
func p384Scalar(_ m: Data) -> Data {
    let trimmed = m.drop(while: { $0 == 0 })
    return Data(repeating: 0, count: max(0, 48 - trimmed.count)) + trimmed
}

/// Checks both halves of a composite signature over `message`.
@available(macOS 26, *)
func verifyComposite(signatureBlob: Data, publicKeyBlob: Data, message: Data) -> Bool {
    guard let (mldsaKey, point) = try? MLDSA87P384Key.components(inKeyBlob: publicKeyBlob),
          let (mldsaSig, r, s) = try? parseCompositeSignature(signatureBlob),
          let ml = try? MLDSA87.PublicKey(rawRepresentation: mldsaKey),
          let ec = try? P384.Signing.PublicKey(x963Representation: point),
          let ecSig = try? P384.Signing.ECDSASignature(rawRepresentation: p384Scalar(r) + p384Scalar(s))
    else { return false }
    let mPrime = MLDSA87P384Key.messageRepresentative(message)
    return ml.isValidSignature(mldsaSig, for: mPrime, context: MLDSA87P384Key.label) && ec.isValidSignature(ecSig, for: mPrime)
}

/// The signature blob in a SIGN_RESPONSE.
func signResponseBlob(_ reply: Data) throws -> Data {
    var r = WireReader(reply)
    guard try r.byte() == 14 else { throw WireError.malformed("not a sign response") }
    let blob = try r.string()
    guard r.isAtEnd else { throw WireError.malformed("trailing bytes after signature") }
    return blob
}

let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)

/// A certificate for `point`, signed by a throwaway P-256 CA.
func makeCert(
    point: Data,
    type: UInt32 = SSHCertificate.userType,
    validAfter: UInt64 = 0,
    validBefore: UInt64 = .max,
    keyID: String = "test",
    principals: [String] = ["someone"],
    ca: P256.Signing.PrivateKey = P256.Signing.PrivateKey()
) throws -> Data {
    try makeCert(
        certType: P384Key.certType,
        writeKey: { $0.string(P384Key.curve); $0.string(point) },
        type: type, validAfter: validAfter, validBefore: validBefore, keyID: keyID, principals: principals, ca: ca
    )
}

/// A certificate for a composite key blob, signed by a throwaway P-256 CA.
func makeCompositeCert(
    keyBlob: Data,
    validAfter: UInt64 = 0,
    validBefore: UInt64 = .max,
    ca: P256.Signing.PrivateKey = P256.Signing.PrivateKey()
) throws -> Data {
    var r = WireReader(keyBlob)
    _ = try r.text()
    let field = try r.string()
    return try makeCert(
        certType: MLDSA87P384Key.certType,
        writeKey: { $0.string(field) },
        validAfter: validAfter, validBefore: validBefore, ca: ca
    )
}

/// A certificate of `certType` whose key fields `writeKey` writes, signed by a throwaway P-256 CA.
func makeCert(
    certType: String,
    writeKey: (inout WireWriter) -> Void,
    type: UInt32 = SSHCertificate.userType,
    validAfter: UInt64 = 0,
    validBefore: UInt64 = .max,
    keyID: String = "test",
    principals: [String] = ["someone"],
    ca: P256.Signing.PrivateKey = P256.Signing.PrivateKey()
) throws -> Data {
    var names = WireWriter()
    for p in principals { names.string(p) }

    var caKey = WireWriter()
    caKey.string("ecdsa-sha2-nistp256")
    caKey.string("nistp256")
    caKey.string(ca.publicKey.x963Representation)

    var w = WireWriter()
    w.string(certType)
    w.string(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
    writeKey(&w)
    w.uint64(1)
    w.uint32(type)
    w.string(keyID)
    w.string(names.data)
    w.uint64(validAfter)
    w.uint64(validBefore)
    w.string(Data()) // critical options
    w.string(Data()) // extensions
    w.string(Data()) // reserved
    w.string(caKey.data)

    let raw = try ca.signature(for: w.data).rawRepresentation
    var rs = WireWriter()
    rs.mpint(unsigned: raw.prefix(32))
    rs.mpint(unsigned: raw.suffix(32))
    var sig = WireWriter()
    sig.string("ecdsa-sha2-nistp256")
    sig.string(rs.data)
    w.string(sig.data)
    return w.data
}

func certLine(_ blob: Data, comment: String = "test", type: String = P384Key.certType) -> String {
    "\(type) \(blob.base64EncodedString()) \(comment)"
}

func request(_ build: (inout WireWriter) -> Void) -> Data {
    var w = WireWriter()
    build(&w)
    return w.data
}

func signRequest(blob: Data, data: Data, flags: UInt32 = 0) -> Data {
    request {
        $0.byte(13)
        $0.string(blob)
        $0.string(data)
        $0.uint32(flags)
    }
}

/// Returns the identities in an IDENTITIES_ANSWER as (blob, comment).
func parseIdentities(_ reply: Data) throws -> [(Data, String)] {
    var r = WireReader(reply)
    guard try r.byte() == 12 else { throw WireError.malformed("not an identities answer") }
    return try (0..<r.uint32()).map { _ in (try r.string(), try r.text()) }
}

/// Returns the ECDSA signature in a SIGN_RESPONSE.
func parseSignature(_ reply: Data) throws -> P384.Signing.ECDSASignature {
    var r = WireReader(reply)
    guard try r.byte() == 14 else { throw WireError.malformed("not a sign response") }
    var sig = WireReader(try r.string())
    guard try sig.text() == P384Key.keyType else { throw WireError.malformed("wrong signature type") }
    var rs = WireReader(try sig.string())
    let scalar = { (m: Data) -> Data in
        let trimmed = m.drop(while: { $0 == 0 })
        return Data(repeating: 0, count: 48 - trimmed.count) + trimmed
    }
    let rBytes = scalar(try rs.string())
    let sBytes = scalar(try rs.string())
    return try P384.Signing.ECDSASignature(rawRepresentation: rBytes + sBytes)
}

// First-key shorthands for single-key tests.
extension Agent {
    var keyBlob: Data { keys[0].blob }
    var authorizedKeysLine: String { keys[0].authorizedKeysLine }
}

/// Collects log lines from any thread.
final class LogLines: @unchecked Sendable {
    private let lock = NSLock()
    private var value: [String] = []
    var lines: [String] { lock.withLock { value } }
    @Sendable func append(_ line: String) { lock.withLock { value.append(line) } }
}
