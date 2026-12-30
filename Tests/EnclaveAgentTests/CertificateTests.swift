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

    #expect(SSHCertificate.supportedTypes.map(\.name) == [P384Key.certType, MLDSA87P384Key.certType])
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

@Test func rejectsHostCertificate() throws {
    let blob = try makeCert(point: SoftwareP384Signer().publicPoint, type: 2)
    #expect(throws: WireError.malformed("not a user certificate")) { try SSHCertificate(blob: blob) }
}

@Test func readsGoodLinesBesideBadBytes() throws {
    let point = SoftwareP384Signer().publicPoint
    let spaced = try makeCert(point: point), tabbed = try makeCert(point: point), bare = try makeCert(point: point)
    let latin1 = Data("caf".utf8) + Data([0xe9])
    let file = try Scratch()
    let path = file.path("key-cert.pub")
    let lines = [
        latin1,
        Data(certLine(spaced, comment: "").utf8) + latin1,
        Data("\(P384Key.certType)\t\(tabbed.base64EncodedString())\ttabs".utf8),
        Data("\(P384Key.certType) \(bare.base64EncodedString())".utf8),
    ]
    try Data(lines.joined(separator: Data("\r\n".utf8))).write(to: URL(fileURLWithPath: path))
    #expect(readCertificates(path: path).map(\.blob) == [spaced, tabbed, bare])
}

@Test func listingLogsCertificateCountsAndProblems() throws {
    let signer = SoftwareP384Signer()
    let good = try SSHCertificate(blob: makeCert(point: signer.publicPoint))
    let expired = try SSHCertificate(blob: makeCert(point: signer.publicPoint, validBefore: nowSeconds))
    let box = Box(), logs = LogLines()
    let agent = try makeAgent(signer, certificates: { box.certs }, log: logs.append)

    for certs in [[], [good], [expired]] {
        box.certs = certs
        _ = agent.handle(Data([11]))
    }
    #expect(logs.lines == [
        "listed keys: 1, certificates: 0 of 0",
        "listed keys: 1, certificates: 1 of 1",
        "listed keys: 1, certificates: 0 of 1; certificate for test-key expired at 2027-01-15T08:00:00Z",
    ])
}

@Test func unusableCertificateFilesAreLogged() throws {
    let point = SoftwareP384Signer().publicPoint
    let good = try makeCert(point: point)
    let scratch = try Scratch()
    let path = scratch.path("key-cert.pub")
    let read = { () -> (certs: [Data], logs: [String]) in
        let logs = LogLines()
        return (readCertificates(path: path, log: logs.append).map(\.blob), logs.lines)
    }

    let missing = read()
    #expect(missing.certs.isEmpty)
    #expect(missing.logs.count == 1)
    #expect(missing.logs.first?.hasPrefix("can't read \(path): ") == true)

    let cases: [(lines: [String], bad: Int, total: Int)] = [
        ([], 0, 0),
        (["# comment", "", " \t", certLine(good)], 0, 1),
        ([certLine(try makeCert(point: point, type: 2))], 1, 1),
        (["# comment", certLine(good.dropLast()), "secret text", certLine(good)], 2, 3),
    ]
    for (lines, bad, total) in cases {
        try lines.joined(separator: "\n").write(toFile: path, atomically: true, encoding: .utf8)
        let result = read()
        #expect(result.certs == (total > bad ? [good] : []))
        #expect(result.logs == (bad == 0 ? [] : ["unusable certificate lines in \(path): \(bad) of \(total)"]))
    }
}

@Test func refusedCertificateLogsWhy() throws {
    let signer = SoftwareP384Signer()
    let point = signer.publicPoint
    let expired = try makeCert(point: point, validBefore: nowSeconds)
    let cases: [(blob: Data, inFile: Bool, reason: String)] = [
        (expired, true, "certificate for test-key expired at 2027-01-15T08:00:00Z"),
        (expired, false, "certificate for test-key expired at 2027-01-15T08:00:00Z and is not in the certificate file"),
        (try makeCert(point: point, validAfter: nowSeconds + 60), true, "certificate for test-key is not valid until 2027-01-15T08:01:00Z"),
        (try makeCert(point: point), false, "certificate for test-key is not in the certificate file"),
        (try makeCert(point: SoftwareP384Signer().publicPoint), true, "unknown key"),
        (Data("\nforged line".utf8), false, "unknown key"),
    ]
    for (blob, inFile, reason) in cases {
        let certs = inFile ? [try SSHCertificate(blob: blob)] : []
        let logs = LogLines()
        let agent = try makeAgent(signer, certificates: { certs }, log: logs.append)
        #expect(agent.handle(signRequest(blob: blob, data: Data("x".utf8))) == Data([5]))
        #expect(logs.lines == ["refused to sign: \(reason)"])
    }
}

@Test(arguments: [UInt64(0), nowSeconds + 1, .max])
func certificateTextStaysOutOfTheLog(validAfter: UInt64) throws {
    let signer = SoftwareP384Signer()
    let forged = "x\nsigned 32 bytes with test-key"
    let blob = try makeCert(point: signer.publicPoint, validAfter: validAfter, keyID: forged, principals: [forged])
    let logs = LogLines()
    let agent = try makeAgent(signer, log: logs.append)
    #expect(agent.handle(signRequest(blob: blob, data: Data("x".utf8))) == Data([5]))
    #expect(logs.lines.count == 1)
    #expect(logs.lines.allSatisfy { !$0.contains("signed 32") && !$0.contains("\n") })
}
