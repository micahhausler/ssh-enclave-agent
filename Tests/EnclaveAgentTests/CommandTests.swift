import Foundation
import Testing

@testable import EnclaveAgent

@Suite struct CommandTests {
    let scratch: Scratch
    let store: KeyStore
    let made = LogLines()

    init() throws {
        scratch = try Scratch()
        store = KeyStore(directory: scratch.dir.appendingPathComponent("keys"))
    }

    /// Commands whose keys are software placeholders and whose `sc_auth` lookup finds `identities`.
    func commands(identities: Set<String> = [], hasMLDSA: Bool = true) -> KeyCommands {
        KeyCommands(
            store: store,
            makeKey: { [made] label, type, auth in
                made.append("\(label) \(type) \(auth.rawValue)")
                return try sampleRecord(label: label, type: type, auth: auth)
            },
            findIdentity: { label in
                guard identities.contains(label) else { throw EnclaveSignerError.notFound(label) }
            },
            hasMLDSA: hasMLDSA
        )
    }

    func parse(_ line: String) throws -> ParsedCommand {
        try ParsedCommand(line.split(separator: " ").map(String.init))
    }

    @Test func parsesFlagsInOrder() throws {
        let c = try parse("serve --label a --cert x --label b")
        #expect(c.name == "serve")
        #expect(c.values == ["--label": ["a", "b"], "--cert": ["x"]])
        #expect(try c.labels() == ["a", "b"])
        #expect(try parse("list").values.isEmpty)
    }

    @Test(arguments: [
        ("", CommandError.unknownCommand),
        ("add --label a", .unknownCommand),
        ("list --label a", .unknownFlag("list", "--label")),
        ("create --cert x", .unknownFlag("create", "--cert")),
        ("delete --label", .missingValue("--label")),
        ("create --label --type ecdsa-sha2-nistp384 --auth none", .missingValue("--label")),
    ])
    func refusesBadArguments(line: String, error: CommandError) {
        #expect(throws: error) { try parse(line) }
    }

    @Test func needsOneOfEachValue() throws {
        #expect(throws: CommandError.needsOne("create", "--type")) { try commands().create(parse("create --label a --auth none")) }
        #expect(throws: CommandError.needsOne("create", "--label")) {
            try commands().create(parse("create --label a --label b --type ecdsa-sha2-nistp384 --auth none"))
        }
        #expect(throws: CommandError.needsLabel("public-key")) { try parse("public-key").labels() }
        #expect(CommandError.needsOne("create", "--type").showsUsage)
        #expect(!CommandError.badValue("x").showsUsage)
    }

    @Test(arguments: [KeyRecord.types[0], KeyRecord.types[1]])
    func createsAndStores(type: String) throws {
        let created = try commands().create(parse("create --label pq --type \(type) --auth presence"))
        let record = try #require(try store.load(label: "pq"))
        #expect(record.type == type)
        #expect(record.auth == .presence)
        #expect(created.line == "\(type) \(record.publicKey.base64EncodedString()) pq")
        #expect(created.summary == "created \(type) key pq (Touch ID or password), \(record.fingerprint)")
        #expect(made.lines == ["pq \(type) presence"])
    }

    @Test(arguments: [
        ("create --label a --type ssh-ed25519 --auth none", "--type is ecdsa-sha2-nistp384 or ssh-mldsa87-p384, not \"ssh-ed25519\""),
        ("create --label a --type ecdsa-sha2-nistp384 --auth face", "--auth is bio, presence, or none, not \"face\""),
        ("create --label .a --type ecdsa-sha2-nistp384 --auth none", KeyStoreError.badLabel(".a").description),
        ("create --label taken --type ecdsa-sha2-nistp384 --auth none", "label \"taken\" already names a key record"),
        ("create --label github --type ecdsa-sha2-nistp384 --auth none", "label \"github\" already names an sc_auth identity"),
    ])
    func refusesToCreate(line: String, message: String) throws {
        try store.create(sampleRecord(label: "taken"))
        #expect {
            try commands(identities: ["github"]).create(parse(line))
        } throws: { "\($0)" == message }
        #expect(made.lines.isEmpty)
    }

    @Test func refusesCompositeKeysWithoutMLDSA() throws {
        #expect(throws: CommandError.badValue("ssh-mldsa87-p384 needs macOS 26 or later for ML-DSA-87 in the Secure Enclave")) {
            try commands(hasMLDSA: false).create(parse("create --label pq --type ssh-mldsa87-p384 --auth bio"))
        }
        _ = try commands(hasMLDSA: false).create(parse("create --label classic --type ecdsa-sha2-nistp384 --auth bio"))
        #expect(made.lines == ["classic ecdsa-sha2-nistp384 bio"])
    }

    @Test func refusesWhenTheIdentityLookupFails() throws {
        let c = KeyCommands(
            store: store,
            makeKey: { _, _, _ in throw EnclaveSignerError.security("not reached") },
            findIdentity: { throw EnclaveSignerError.ambiguous($0, 2) }
        )
        #expect {
            try c.create(parse("create --label a --type ecdsa-sha2-nistp384 --auth none"))
        } throws: { "\($0)" == EnclaveSignerError.ambiguous("a", 2).description }
    }

    @Test func listsInColumns() throws {
        #expect(try commands().list().isEmpty)
        let a = try sampleRecord(label: "github", type: P384Key.keyType, auth: .none)
        let b = try sampleRecord(label: "pq-hosts", auth: .bio)
        try store.create(b)
        try store.create(a)
        #expect(try commands().list() == [
            "github    ecdsa-sha2-nistp384  none      \(a.fingerprint)  2027-01-15",
            "pq-hosts  ssh-mldsa87-p384     bio       \(b.fingerprint)  2027-01-15",
        ])
    }

    @Test func deletesWithTheFingerprint() throws {
        let record = try sampleRecord(label: "pq")
        try store.create(record)
        #expect(throws: KeyStoreError.self) { try commands().delete(parse("delete --label pq --fingerprint SHA256:x")) }
        #expect(throws: CommandError.needsOne("delete", "--fingerprint")) { try commands().delete(parse("delete --label pq")) }
        #expect(try commands().delete(parse("delete --label pq --fingerprint \(record.fingerprint)"))
            == "deleted pq (\(record.fingerprint)); a running agent keeps serving it until it restarts")
        #expect(try store.load(label: "pq") == nil)
    }

    @Test func notFoundHintQuotesTheLabel() {
        #expect(EnclaveSignerError.notFound("pq-hosts").description.contains("create --label pq-hosts --type"))
        #expect(EnclaveSignerError.notFound("my key").description.contains("create --label 'my key' --type"))
        #expect(shellQuoted("it's") == "'it'\\''s'")
        #expect(shellQuoted("") == "''")
    }
}
