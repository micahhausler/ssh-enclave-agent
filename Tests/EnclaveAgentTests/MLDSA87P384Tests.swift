import CryptoKit
import Foundation
import Testing

@testable import EnclaveAgent

@available(macOS 26, *)
struct VectorKeys {
    let mldsa: MLDSA87.PrivateKey
    let ecdsa: P384.Signing.PrivateKey

    init() throws {
        mldsa = try MLDSA87.PrivateKey(seedRepresentation: CompositeVector.seed.prefix(32), publicKey: nil)
        ecdsa = try P384.Signing.PrivateKey(rawRepresentation: CompositeVector.seed.suffix(48))
    }
}

@Suite struct MLDSA87P384Tests {
    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable))
    func keyFromSeedMatchesTheDraft() throws {
        let keys = try VectorKeys()
        let blob = try MLDSA87P384Key.publicKeyBlob(
            mldsa: keys.mldsa.publicKey.rawRepresentation,
            point: keys.ecdsa.publicKey.x963Representation
        )
        #expect(blob.count == 2717)
        #expect(blob == CompositeVector.publicKeyBlob)
        let parts = try MLDSA87P384Key.components(inKeyBlob: blob)
        #expect(parts.mldsa == keys.mldsa.publicKey.rawRepresentation)
        #expect(parts.point == keys.ecdsa.publicKey.x963Representation)
    }

    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable))
    func draftSignatureVerifiesAndReencodes() throws {
        let keys = try VectorKeys()
        #expect(CompositeVector.signatureBlob.count == 4755)
        let (mldsa, r, s) = try parseCompositeSignature(CompositeVector.signatureBlob)
        let mPrime = MLDSA87P384Key.messageRepresentative(CompositeVector.message)
        #expect(keys.mldsa.publicKey.isValidSignature(mldsa, for: mPrime, context: MLDSA87P384Key.label))
        let ecdsa = try P384.Signing.ECDSASignature(rawRepresentation: p384Scalar(r) + p384Scalar(s))
        #expect(keys.ecdsa.publicKey.isValidSignature(ecdsa, for: mPrime))
        #expect(verifyComposite(
            signatureBlob: CompositeVector.signatureBlob,
            publicKeyBlob: CompositeVector.publicKeyBlob,
            message: CompositeVector.message
        ))
        #expect(!verifyComposite(
            signatureBlob: CompositeVector.signatureBlob,
            publicKeyBlob: CompositeVector.publicKeyBlob,
            message: Data("another message".utf8)
        ))

        let reencoded = try MLDSA87P384Key.signatureBlob(mldsa: mldsa, ecdsaDER: ecdsa.derRepresentation)
        #expect(reencoded == CompositeVector.signatureBlob)
    }

    @Test func messageRepresentativeLayout() {
        let message = CompositeVector.message
        let m = MLDSA87P384Key.messageRepresentative(message)
        #expect(m.count == 130)
        #expect(m.prefix(32) == Data("CompositeAlgorithmSignatures2025".utf8))
        #expect(m.dropFirst(32).prefix(33) == Data("COMPSIG-MLDSA87-ECDSA-P384-SHA512".utf8))
        #expect(m[m.startIndex + 65] == 0)
        #expect(m.suffix(64) == Data(SHA512.hash(data: message)))
    }

    @Test func encodingRejectsBadSizes() throws {
        let mldsa = Data(repeating: 7, count: 2592)
        let point = SoftwareP384Signer().publicPoint
        let good = try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa, point: point)
        #expect(try MLDSA87P384Key.components(inKeyBlob: good).mldsa == mldsa)

        #expect(throws: WireError.self) { try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa.dropLast(), point: point) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa + Data([0]), point: point) }
        var compressed = Data(point.prefix(49))
        compressed[0] = 0x02
        #expect(throws: WireError.self) { try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa, point: compressed) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa, point: point.dropLast()) }
        var notUncompressed = point
        notUncompressed[0] = 0x03
        #expect(throws: WireError.self) { try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa, point: notUncompressed) }

        let der = try P384.Signing.PrivateKey().signature(for: Data()).derRepresentation
        let sig = Data(repeating: 1, count: 4627)
        #expect(try MLDSA87P384Key.signatureBlob(mldsa: sig, ecdsaDER: der).count > 4627)
        #expect(throws: WireError.self) { try MLDSA87P384Key.signatureBlob(mldsa: sig.dropLast(), ecdsaDER: der) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.signatureBlob(mldsa: sig + Data([0]), ecdsaDER: der) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.signatureBlob(mldsa: sig, ecdsaDER: der.dropLast()) }
    }

    @Test func componentsRejectBadBlobs() throws {
        let mldsa = Data(repeating: 7, count: 2592)
        let point = SoftwareP384Signer().publicPoint
        let good = try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa, point: point)
        let field = { (inner: Data) -> Data in
            var w = WireWriter()
            w.string(MLDSA87P384Key.keyType)
            w.string(inner)
            return w.data
        }
        var shortPoint = WireWriter()
        shortPoint.raw(mldsa)
        shortPoint.string(point.dropLast())
        var extraInside = WireWriter()
        extraInside.raw(mldsa)
        extraInside.string(point)
        extraInside.byte(0)

        #expect(throws: WireError.self) { try MLDSA87P384Key.components(inKeyBlob: good + Data([0])) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.components(inKeyBlob: good.dropLast()) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.components(inKeyBlob: field(mldsa)) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.components(inKeyBlob: field(shortPoint.data)) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.components(inKeyBlob: field(extraInside.data)) }
        #expect(throws: WireError.self) { try MLDSA87P384Key.components(inKeyBlob: P384Key.publicKeyBlob(x963: point)) }
    }

    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable))
    func agentListsAndSigns() throws {
        let signer = SoftwareCompositeSigner()
        let agent = try Agent(signer: signer, comment: "pq-key")
        let ids = try parseIdentities(agent.handle(Data([11])))
        #expect(ids.map(\.0) == [try signer.publicKeyBlob])
        #expect(ids.map(\.1) == ["pq-key"])

        let message = Data("composite session".utf8)
        let sig = try signResponseBlob(agent.handle(signRequest(blob: agent.keyBlob, data: message)))
        #expect(verifyComposite(signatureBlob: sig, publicKeyBlob: agent.keyBlob, message: message))
        #expect(!verifyComposite(signatureBlob: sig, publicKeyBlob: try SoftwareCompositeSigner().publicKeyBlob, message: message))
        #expect(agent.authorizedKeysLine.hasPrefix("ssh-mldsa87-p384 "))
        #expect(agent.authorizedKeysLine.hasSuffix(" pq-key"))
    }

    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable))
    func servesBesideP384() throws {
        let composite = SoftwareCompositeSigner(), p384 = SoftwareP384Signer()
        let agent = try Agent(keys: [AgentKey(signer: p384, comment: "classic"), AgentKey(signer: composite, comment: "pq")])
        let ids = try parseIdentities(agent.handle(Data([11])))
        #expect(ids.map(\.1) == ["classic", "pq"])

        let message = Data("two kinds".utf8)
        let classic = try parseSignature(agent.handle(signRequest(blob: agent.keys[0].blob, data: message)))
        #expect(p384.key.publicKey.isValidSignature(classic, for: SHA384.hash(data: message)))
        let pq = try signResponseBlob(agent.handle(signRequest(blob: agent.keys[1].blob, data: message)))
        #expect(verifyComposite(signatureBlob: pq, publicKeyBlob: agent.keys[1].blob, message: message))
        #expect(agent.authorizedKeysLines[1].hasPrefix("ssh-mldsa87-p384 "))
    }

    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable))
    func certificateParsesAndIsListedAfterItsKey() throws {
        let signer = SoftwareCompositeSigner()
        let blob = try makeCompositeCert(keyBlob: signer.publicKeyBlob, validAfter: nowSeconds - 60, validBefore: nowSeconds + 60)
        let cert = try SSHCertificate(blob: blob)
        #expect(cert.publicKeyBlob == (try signer.publicKeyBlob))
        #expect(cert.validAfter == nowSeconds - 60)

        let agent = try Agent(signer: signer, comment: "pq-key", certificates: { [cert] }, now: { fixedNow })
        let ids = try parseIdentities(agent.handle(Data([11])))
        #expect(ids.map(\.0) == [agent.keyBlob, blob])
        #expect(ids.map(\.1) == ["pq-key", "pq-key certificate"])

        let message = Data("composite cert session".utf8)
        let sig = try signResponseBlob(agent.handle(signRequest(blob: blob, data: message)))
        #expect(verifyComposite(signatureBlob: sig, publicKeyBlob: agent.keyBlob, message: message))
    }

    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable))
    func certificateFileSkipsATruncatedKeyField() throws {
        let signer = SoftwareCompositeSigner()
        let good = try makeCompositeCert(keyBlob: signer.publicKeyBlob)
        let keyBlob = try signer.publicKeyBlob
        var r = WireReader(keyBlob)
        _ = try r.text()
        let field = try r.string()
        let truncated = try makeCert(certType: MLDSA87P384Key.certType, writeKey: { $0.string(field.dropLast()) })
        #expect(throws: WireError.self) { try SSHCertificate(blob: truncated) }

        let scratch = try Scratch()
        let path = scratch.path("pq-cert.pub")
        try [
            certLine(truncated, type: MLDSA87P384Key.certType),
            certLine(good, type: MLDSA87P384Key.certType),
        ].joined(separator: "\n").write(toFile: path, atomically: true, encoding: .utf8)
        let logs = LogLines()
        #expect(readCertificates(path: path, log: logs.append).map(\.blob) == [good])
        #expect(logs.lines == ["unusable certificate lines in \(path): 1 of 2"])
    }

    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable))
    func expiredCertificateIsRefusedLikeP384() throws {
        let signer = SoftwareCompositeSigner()
        let expired = try SSHCertificate(blob: makeCompositeCert(keyBlob: signer.publicKeyBlob, validBefore: nowSeconds))
        let logs = LogLines()
        let agent = try Agent(signer: signer, comment: "test-key", certificates: { [expired] }, now: { fixedNow }, log: logs.append)

        #expect(try parseIdentities(agent.handle(Data([11]))).map(\.0) == [agent.keyBlob])
        #expect(agent.handle(signRequest(blob: expired.blob, data: Data("x".utf8))) == Data([5]))
        #expect(logs.lines == [
            "listed keys: 1, certificates: 0 of 1; certificate for test-key expired at 2027-01-15T08:00:00Z",
            "refused to sign: certificate for test-key expired at 2027-01-15T08:00:00Z",
        ])
    }
}
