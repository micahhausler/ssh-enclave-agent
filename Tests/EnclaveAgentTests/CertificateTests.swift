import CryptoKit
import Foundation
import Testing

@testable import EnclaveAgent

let nowSeconds = UInt64(fixedNow.timeIntervalSince1970)

@Test func parsesCertificate() throws {
    let signer = SoftwareP384Signer()
    let blob = try makeCert(point: signer.publicPoint, validAfter: 10, validBefore: 20)
    let cert = try SSHCertificate(blob: blob)
    #expect(cert.blob == blob)
    #expect(cert.publicKeyBlob == (try signer.publicKeyBlob))
    #expect(cert.validAfter == 10)
    #expect(cert.validBefore == 20)
}

@Test func rejectsPlainKeyAsCertificate() throws {
    let blob = try P384Key.publicKeyBlob(x963: SoftwareP384Signer().publicPoint)
    #expect(throws: WireError.self) { try SSHCertificate(blob: blob) }
}

@Test func rejectsTruncatedOrPaddedCertificate() throws {
    let blob = try makeCert(point: SoftwareP384Signer().publicPoint)
    #expect(throws: WireError.truncated) { try SSHCertificate(blob: blob.dropLast()) }
    #expect(throws: WireError.self) { try SSHCertificate(blob: blob + Data([0])) }
}

@Test func validityBounds() throws {
    let point = SoftwareP384Signer().publicPoint
    let cert = try SSHCertificate(blob: makeCert(point: point, validAfter: 100, validBefore: 200))
    #expect(!cert.isValid(at: Date(timeIntervalSince1970: 99)))
    #expect(cert.isValid(at: Date(timeIntervalSince1970: 100)))
    #expect(cert.isValid(at: Date(timeIntervalSince1970: 199)))
    #expect(!cert.isValid(at: Date(timeIntervalSince1970: 200)))
    #expect(!cert.isValid(at: Date(timeIntervalSince1970: -1)))
}

@Test func offersAndSignsWithMatchingCertificate() throws {
    let signer = SoftwareP384Signer()
    let blob = try makeCert(point: signer.publicPoint, validAfter: nowSeconds - 60, validBefore: nowSeconds + 60)
    let cert = try SSHCertificate(blob: blob)
    let agent = try makeAgent(signer, certificates: { [cert] })

    let ids = try parseIdentities(agent.handle(Data([11])))
    #expect(ids.map(\.0) == [agent.keyBlob, blob])
    #expect(ids[1].1 == "test-key certificate")

    let message = Data("cert session".utf8)
    let sig = try parseSignature(agent.handle(signRequest(blob: blob, data: message)))
    #expect(signer.key.publicKey.isValidSignature(sig, for: SHA384.hash(data: message)))
}

@Test func foreverCertificateOffered() throws {
    let signer = SoftwareP384Signer()
    let cert = try SSHCertificate(blob: makeCert(point: signer.publicPoint, validAfter: 0, validBefore: .max))
    let agent = try makeAgent(signer, certificates: { [cert] })
    #expect(try parseIdentities(agent.handle(Data([11]))).count == 2)
}

@Test func skipsCertificatesItCannotUse() throws {
    let signer = SoftwareP384Signer()
    let other = try SSHCertificate(blob: makeCert(point: SoftwareP384Signer().publicPoint))
    let expired = try SSHCertificate(blob: makeCert(point: signer.publicPoint, validAfter: 0, validBefore: nowSeconds))
    let early = try SSHCertificate(blob: makeCert(point: signer.publicPoint, validAfter: nowSeconds + 1))
    let agent = try makeAgent(signer, certificates: { [other, expired, early] })

    #expect(try parseIdentities(agent.handle(Data([11]))).map(\.0) == [agent.keyBlob])
    for cert in [other, expired, early] {
        #expect(agent.handle(signRequest(blob: cert.blob, data: Data("x".utf8))) == Data([5]))
    }
}

@Test func readsCertificateFileAndSkipsJunk() throws {
    let signer = SoftwareP384Signer()
    let a = try makeCert(point: signer.publicPoint)
    let b = try makeCert(point: signer.publicPoint)
    let lines = [
        certLine(a),
        "",
        "garbage",
        "\(P384Key.certType) !!!notbase64!!!",
        "\(P384Key.certType) \(Data([1, 2, 3]).base64EncodedString())",
        "ecdsa-sha2-nistp384 \(try P384Key.publicKeyBlob(x963: signer.publicPoint).base64EncodedString())",
        "\(P384Key.certType) \(a.prefix(a.count / 2).base64EncodedString())",
        certLine(a.dropLast()),
        certLine(a + Data([0, 0, 0, 0])),
        certLine(b, comment: "two words"),
    ]
    let scratch = try Scratch()
    let file = scratch.path("key-cert.pub")
    try lines.joined(separator: "\n").write(toFile: file, atomically: true, encoding: .utf8)

    #expect(readCertificates(path: file).map(\.blob) == [a, b])
    #expect(readCertificates(path: scratch.path("missing")).isEmpty)
}

@Test func rereadsCertificatesPerRequest() throws {
    let signer = SoftwareP384Signer()
    let blob = try makeCert(point: signer.publicPoint)
    let box = Box()
    let agent = try makeAgent(signer, certificates: { box.certs })
    #expect(try parseIdentities(agent.handle(Data([11]))).count == 1)
    box.certs = [try SSHCertificate(blob: blob)]
    #expect(try parseIdentities(agent.handle(Data([11]))).count == 2)
}

@Test func rejectsUnsupportedCertificateType() throws {
    let blob = try makeCert(point: SoftwareP384Signer().publicPoint)
    let otherType = "ecdsa-sha2-nistp256-cert-v01@openssh.com"
    var w = WireWriter()
    w.string(otherType)
    let renamed = w.data + blob.dropFirst(4 + P384Key.certType.utf8.count)

    #expect(SSHCertificate.supportedTypes.map(\.name) == [P384Key.certType])
    #expect(SSHCertificate.supportedType(named: otherType) == nil)
    #expect(throws: WireError.malformed("unsupported certificate type")) { try SSHCertificate(blob: renamed) }

    let scratch = try Scratch()
    let file = scratch.path("key-cert.pub")
    try ["\(otherType) \(renamed.base64EncodedString()) test", certLine(blob)].joined(separator: "\n")
        .write(toFile: file, atomically: true, encoding: .utf8)
    #expect(readCertificates(path: file).map(\.blob) == [blob])
}

@Test func matchesCertificateByPublicKeyBlob() throws {
    struct BlobSigner: KeySigner {
        let keyType = "test-key-type"
        let publicKeyBlob: Data
        func sign(_ data: Data) throws -> Data { Data("signature".utf8) }
    }
    let blob = try makeCert(point: SoftwareP384Signer().publicPoint)
    let cert = try SSHCertificate(blob: blob)
    let agent = try Agent(
        signer: BlobSigner(publicKeyBlob: cert.publicKeyBlob),
        comment: "test-key",
        certificates: { [cert] },
        now: { fixedNow }
    )

    #expect(try parseIdentities(agent.handle(Data([11]))).map(\.0) == [cert.publicKeyBlob, blob])
    let reply = request {
        $0.byte(14)
        $0.string("signature")
    }
    #expect(agent.handle(signRequest(blob: blob, data: Data("x".utf8))) == reply)
}

final class Box: @unchecked Sendable {
    private let lock = NSLock()
    private var value: [SSHCertificate] = []
    var certs: [SSHCertificate] {
        get { lock.withLock { value } }
        set { lock.withLock { value = newValue } }
    }
}
