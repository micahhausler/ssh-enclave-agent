import CryptoKit
import Foundation
import Testing

@testable import EnclaveAgent

struct TwoKeys {
    let a = SoftwareP384Signer()
    let b = SoftwareP384Signer()
    let certA: Data
    let certB1: Data
    let certB2: Data
    let agent: Agent

    init() throws {
        certA = try makeCert(point: a.publicPoint)
        certB1 = try makeCert(point: b.publicPoint)
        certB2 = try makeCert(point: b.publicPoint)
        let expiredA = try makeCert(point: a.publicPoint, validAfter: 0, validBefore: nowSeconds)
        let certs = try [certB1, expiredA, certA, certB2].map(SSHCertificate.init(blob:))
        agent = try Agent(
            keys: [AgentKey(signer: a, comment: "key-a"), AgentKey(signer: b, comment: "key-b")],
            certificates: { certs },
            now: { fixedNow }
        )
    }
}

@Test func listsEachKeyThenItsCertificates() throws {
    let k = try TwoKeys()
    let ids = try parseIdentities(k.agent.handle(Data([11])))
    #expect(ids.map(\.0) == [k.agent.keys[0].blob, k.certA, k.agent.keys[1].blob, k.certB1, k.certB2])
    #expect(ids.map(\.1) == ["key-a", "key-a certificate", "key-b", "key-b certificate", "key-b certificate"])
}

@Test func signsWithTheKeyThatMatches() throws {
    let k = try TwoKeys()
    let cases: [(Data, SoftwareP384Signer, SoftwareP384Signer)] = [
        (k.agent.keys[0].blob, k.a, k.b),
        (k.certA, k.a, k.b),
        (k.agent.keys[1].blob, k.b, k.a),
        (k.certB1, k.b, k.a),
        (k.certB2, k.b, k.a),
    ]
    for (blob, signer, other) in cases {
        let message = Data("multi-key session".utf8)
        let sig = try parseSignature(k.agent.handle(signRequest(blob: blob, data: message)))
        let digest = SHA384.hash(data: message)
        #expect(signer.key.publicKey.isValidSignature(sig, for: digest))
        #expect(!other.key.publicKey.isValidSignature(sig, for: digest))
    }
}

@Test func refusesBlobsForNoServedKey() throws {
    let k = try TwoKeys()
    let stranger = SoftwareP384Signer()
    let blobs = [
        try P384Key.publicKeyBlob(x963: stranger.publicPoint),
        try makeCert(point: stranger.publicPoint),
        try makeCert(point: k.a.publicPoint, validAfter: 0, validBefore: nowSeconds),
    ]
    for blob in blobs {
        #expect(k.agent.handle(signRequest(blob: blob, data: Data("x".utf8))) == Data([5]))
    }
}

@Test func attachesCertificateOnlyToItsKey() throws {
    let a = SoftwareP384Signer(), b = SoftwareP384Signer()
    let certB = try SSHCertificate(blob: makeCert(point: b.publicPoint))
    let agent = try Agent(
        keys: [AgentKey(signer: a, comment: "key-a"), AgentKey(signer: b, comment: "key-b")],
        certificates: { [certB] },
        now: { fixedNow }
    )
    let ids = try parseIdentities(agent.handle(Data([11])))
    #expect(ids.map(\.1) == ["key-a", "key-b", "key-b certificate"])
    #expect(ids[2].0 == certB.blob)
}

@Test func rejectsDuplicateLabel() throws {
    let keys = [
        try AgentKey(signer: SoftwareP384Signer(), comment: "same"),
        try AgentKey(signer: SoftwareP384Signer(), comment: "same"),
    ]
    #expect(throws: AgentError.duplicateLabel("same")) { try Agent(keys: keys) }
}

@Test func rejectsSameKeyUnderTwoLabels() throws {
    let signer = SoftwareP384Signer()
    let keys = [
        try AgentKey(signer: SoftwareP384Signer(), comment: "other"),
        try AgentKey(signer: signer, comment: "first"),
        try AgentKey(signer: signer, comment: "second"),
    ]
    #expect(throws: AgentError.sameKey("first", "second")) { try Agent(keys: keys) }
}

@Test func rejectsNoKeys() {
    #expect(throws: AgentError.noKeys) { try Agent(keys: []) }
}

@Test func authorizedKeysLinesFollowKeyOrder() throws {
    let a = SoftwareP384Signer(), b = SoftwareP384Signer()
    let agent = try Agent(keys: [AgentKey(signer: b, comment: "key-b"), AgentKey(signer: a, comment: "key-a")])
    #expect(agent.authorizedKeysLines == [
        AgentKey.authorizedKeysLine(keyType: P384Key.keyType, blob: try P384Key.publicKeyBlob(x963: b.publicPoint), comment: "key-b"),
        AgentKey.authorizedKeysLine(keyType: P384Key.keyType, blob: try P384Key.publicKeyBlob(x963: a.publicPoint), comment: "key-a"),
    ])
}
