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
    var names = WireWriter()
    for p in principals { names.string(p) }

    var caKey = WireWriter()
    caKey.string("ecdsa-sha2-nistp256")
    caKey.string("nistp256")
    caKey.string(ca.publicKey.x963Representation)

    var w = WireWriter()
    w.string(P384Key.certType)
    w.string(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
    w.string(P384Key.curve)
    w.string(point)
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

func certLine(_ blob: Data, comment: String = "test") -> String {
    "\(P384Key.certType) \(blob.base64EncodedString()) \(comment)"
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
