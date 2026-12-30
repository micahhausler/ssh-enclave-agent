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

struct ResolveCase {
    let scratch: Scratch
    let store: KeyStore
    let identity = SoftwareP384Signer()
    let fromRecord = SoftwareP384Signer()

    init(record: String? = nil) throws {
        scratch = try Scratch()
        store = KeyStore(directory: scratch.dir.appendingPathComponent("keys"))
        if let record { try store.create(sampleRecord(label: record)) }
    }

    func resolve(_ label: String, identities: Set<String>) throws -> any KeySigner {
        try resolveSigner(
            label: label,
            store: store,
            enclave: { label in
                guard identities.contains(label) else { throw EnclaveSignerError.notFound(label) }
                return identity
            },
            record: { _ in fromRecord }
        )
    }

    func blob(_ signer: any KeySigner) throws -> Data { try signer.publicKeyBlob }
}

@Test func resolvesARecordOnly() throws {
    let c = try ResolveCase(record: "pq")
    #expect(try c.blob(c.resolve("pq", identities: [])) == c.blob(c.fromRecord))
}

@Test func resolvesAnIdentityOnly() throws {
    let c = try ResolveCase(record: "pq")
    #expect(try c.blob(c.resolve("classic", identities: ["classic"])) == c.blob(c.identity))
    #expect(try c.blob(c.resolve("has space", identities: ["has space"])) == c.blob(c.identity))
}

@Test func refusesALabelThatNamesBoth() throws {
    let c = try ResolveCase(record: "pq")
    #expect(throws: LabelError.namesBoth("pq")) { try c.resolve("pq", identities: ["pq"]) }
    #expect(LabelError.namesBoth("pq").description == "label \"pq\" names both an sc_auth identity and a key record; rename one")
}

@Test func reportsTheIdentityErrorForNeither() throws {
    let c = try ResolveCase(record: "pq")
    #expect {
        try c.resolve("absent", identities: [])
    } throws: { error in
        if case EnclaveSignerError.notFound("absent") = error { return true }
        return false
    }
}

@Test func refusesARecordBesideAFailedLookup() throws {
    let c = try ResolveCase(record: "pq")
    #expect {
        try resolveSigner(
            label: "pq", store: c.store,
            enclave: { throw EnclaveSignerError.ambiguous($0, 2) },
            record: { _ in c.fromRecord }
        )
    } throws: { error in
        if case EnclaveSignerError.ambiguous("pq", 2) = error { return true }
        return false
    }
}

@Test func softwareRecordDoesNotRestore() throws {
    let c = try ResolveCase(record: "pq")
    let expected: String
    if #available(macOS 26, *) {
        expected = "key pq can't be restored on this Mac's Secure Enclave"
    } else {
        expected = LabelError.needsMacOS26("pq").description
    }
    #expect {
        try resolveSigner(label: "pq", store: c.store, enclave: { throw EnclaveSignerError.notFound($0) })
    } throws: { error in
        "\(error)" == expected
    }
}

@Test func softwareP384RecordDoesNotRestore() throws {
    let scratch = try Scratch()
    let store = KeyStore(directory: scratch.dir.appendingPathComponent("keys"))
    try store.create(sampleRecord(label: "classic", type: P384Key.keyType))
    #expect {
        try resolveSigner(label: "classic", store: store, enclave: { throw EnclaveSignerError.notFound($0) })
    } throws: { error in
        "\(error)" == "key classic can't be restored on this Mac's Secure Enclave"
    }
}
