import CryptoKit
import Darwin
import Foundation
import Testing

@testable import EnclaveAgent

/// A record with a well-formed public key and placeholder handles.
func sampleRecord(
    label: String = "pq-test",
    type: String = MLDSA87P384Key.keyType,
    auth: KeyAuth = .bio,
    publicKey: Data? = nil,
    mldsa87: Data?? = .none
) throws -> KeyRecord {
    let composite = type == MLDSA87P384Key.keyType
    let point = SoftwareP384Signer().publicPoint
    let blob = try publicKey ?? (composite
        ? MLDSA87P384Key.publicKeyBlob(mldsa: Data((0..<2592).map { _ in UInt8.random(in: 0...255) }), point: point)
        : P384Key.publicKeyBlob(x963: point))
    return KeyRecord(
        type: type, label: label, auth: auth, created: Date(timeIntervalSince1970: 1_800_000_000),
        publicKey: blob, mldsa87: mldsa87 ?? (composite ? Data(repeating: 1, count: 2857) : nil), p384: Data(repeating: 2, count: 358)
    )
}

func mode(_ path: String) -> mode_t {
    var st = stat()
    return lstat(path, &st) == 0 ? st.st_mode & 0o7777 : 0
}

@Suite struct KeyRecordTests {
    let scratch: Scratch
    let store: KeyStore

    init() throws {
        scratch = try Scratch()
        store = KeyStore(directory: scratch.dir.appendingPathComponent("keys"))
    }

    @Test func roundTripsWithPrivateModes() throws {
        let record = try sampleRecord()
        try store.create(record)
        #expect(try store.load(label: "pq-test") == record)
        #expect(mode(store.path(for: "pq-test")) == 0o600)
        #expect(mode(store.directory.path) == 0o700)
        #expect(try FileManager.default.contentsOfDirectory(atPath: store.directory.path) == ["pq-test.json"])

        let json = try String(contentsOfFile: store.path(for: "pq-test"), encoding: .utf8)
        #expect(json.contains("\"created\" : \"2027-01-15T08:00:00Z\""))
        #expect(json.contains("\"type\" : \"ssh-mldsa87-p384\""))
        #expect(json.contains("\"auth\" : \"bio\""))
    }

    @Test func missingRecordIsNil() throws {
        #expect(try store.load(label: "absent") == nil)
        #expect(try store.list().isEmpty)
    }

    @Test func refusesASecondCreate() throws {
        let first = try sampleRecord()
        try store.create(first)
        #expect(throws: KeyStoreError.exists("pq-test")) { try store.create(sampleRecord()) }
        #expect(try store.load(label: "pq-test") == first)
        #expect(try FileManager.default.contentsOfDirectory(atPath: store.directory.path) == ["pq-test.json"])
    }

    @Test(arguments: ["", ".hidden", "a/b", "..", "has space", String(repeating: "a", count: 65), "caf\u{e9}"])
    func rejectsBadLabels(label: String) throws {
        #expect(throws: KeyStoreError.badLabel(label)) { try KeyStore.validate(label: label) }
        #expect(throws: KeyStoreError.badLabel(label)) { try store.load(label: label) }
    }

    @Test(arguments: ["a", "pq-hosts", "A.b_c-9", "-x", "_", String(repeating: "a", count: 64)])
    func acceptsGoodLabels(label: String) throws {
        try KeyStore.validate(label: label)
    }

    @Test func refusesAWideMode() throws {
        try store.create(sampleRecord())
        let path = store.path(for: "pq-test")
        chmod(path, 0o644)
        #expect(throws: KeyStoreError.badMode(path, 0o644)) { try store.load(label: "pq-test") }
        #expect(throws: KeyStoreError.badMode(path, 0o644)) { try store.list() }
        #expect(KeyStoreError.badMode(path, 0o644).description == "refusing key record \(path): mode 0644, expected 0600")
    }

    @Test func refusesASymlink() throws {
        try store.create(sampleRecord(label: "real"))
        let link = store.path(for: "alias")
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: store.path(for: "real"))
        #expect(throws: KeyStoreError.unreadable(link, "it is a symlink")) { try store.load(label: "alias") }
    }

    @Test func refusesAMismatchedLabel() throws {
        try store.create(sampleRecord(label: "one"))
        let renamed = store.path(for: "two")
        try FileManager.default.moveItem(atPath: store.path(for: "one"), toPath: renamed)
        #expect(throws: KeyStoreError.unreadable(renamed, "it holds label \"one\"")) { try store.load(label: "two") }
    }

    @Test func refusesUnknownVersionTypeAndBadJSON() throws {
        try store.create(sampleRecord())
        let path = store.path(for: "pq-test")
        let original = try String(contentsOfFile: path, encoding: .utf8)
        let cases: [(String, String)] = [
            (original.replacingOccurrences(of: "\"version\" : 1", with: "\"version\" : 2"), "unknown version 2"),
            (original.replacingOccurrences(of: "\"ssh-mldsa87-p384\"", with: "\"ssh-ed25519\""), "unknown key type \"ssh-ed25519\""),
            (original.replacingOccurrences(of: "\"bio\"", with: "\"face\""), "not a valid record"),
            (String(original.prefix(40)), "not a valid record"),
            ("", "not a valid record"),
        ]
        for (body, why) in cases {
            try Data(body.utf8).write(to: URL(fileURLWithPath: path))
            chmod(path, 0o600)
            #expect(throws: KeyStoreError.unreadable(path, why)) { try store.load(label: "pq-test") }
        }
    }

    @Test func roundTripsAP384Record() throws {
        let record = try sampleRecord(label: "classic", type: P384Key.keyType, auth: .none)
        try store.create(record)
        #expect(try store.load(label: "classic") == record)
        let json = try String(contentsOfFile: store.path(for: "classic"), encoding: .utf8)
        #expect(json.contains("\"type\" : \"ecdsa-sha2-nistp384\""))
        #expect(!json.contains("mldsa87"))
    }

    @Test func refusesFieldsThatDontFitTheType() throws {
        let composite = try sampleRecord(label: "pq")
        let p384 = try sampleRecord(label: "classic", type: P384Key.keyType)
        let cases: [(KeyRecord, String)] = [
            (try sampleRecord(label: "a", type: P384Key.keyType, mldsa87: Data([1])), "it has an ML-DSA-87 key"),
            (try sampleRecord(label: "b", publicKey: composite.publicKey, mldsa87: .some(nil)), "it has no ML-DSA-87 key"),
            (try sampleRecord(label: "c", type: P384Key.keyType, publicKey: composite.publicKey), "its public key is not an ecdsa-sha2-nistp384 key"),
            (try sampleRecord(label: "d", publicKey: p384.publicKey), "its public key is not an ssh-mldsa87-p384 key"),
            (try sampleRecord(label: "e", type: P384Key.keyType, publicKey: p384.publicKey + Data([0])), "its public key is not an ecdsa-sha2-nistp384 key"),
        ]
        for (record, why) in cases {
            try store.create(record)
            #expect(throws: KeyStoreError.unreadable(store.path(for: record.label), why)) { try store.load(label: record.label) }
        }
    }

    @Test func tightensAnExistingDirectory() throws {
        try FileManager.default.createDirectory(at: store.directory, withIntermediateDirectories: true)
        chmod(store.directory.path, 0o755)
        try store.create(sampleRecord())
        #expect(mode(store.directory.path) == 0o700)
    }

    @Test func refusesASymlinkedDirectory() throws {
        let real = scratch.dir.appendingPathComponent("elsewhere")
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: store.directory, withDestinationURL: real)
        #expect(throws: KeyStoreError.failed("refusing key directory \(store.directory.path): not a directory")) {
            try store.create(sampleRecord())
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: real.path).isEmpty)
    }

    @Test func listNamesAStrayFile() throws {
        try store.create(sampleRecord())
        let stray = store.path(for: "github copy")
        try Data().write(to: URL(fileURLWithPath: stray))
        #expect(throws: KeyStoreError.unreadable(stray, "its name is not a valid label")) { try store.list() }
    }

    @Test func listsByLabelAndIgnoresOtherFiles() throws {
        let b = try sampleRecord(label: "b"), a = try sampleRecord(label: "a", type: P384Key.keyType, auth: .none)
        try store.create(b)
        try store.create(a)
        try Data().write(to: store.directory.appendingPathComponent(".a.leftover.tmp"))
        try Data().write(to: store.directory.appendingPathComponent("notes.txt"))
        #expect(try store.list() == [a, b])
    }

    @Test func deleteChecksTheFingerprint() throws {
        let record = try sampleRecord()
        try store.create(record)
        let wrong = "SHA256:" + String(repeating: "A", count: 43)
        #expect(throws: KeyStoreError.fingerprintMismatch("pq-test", actual: record.fingerprint, given: wrong)) {
            try store.delete(label: "pq-test", fingerprint: wrong)
        }
        #expect(try store.load(label: "pq-test") == record)

        #expect(try store.delete(label: "pq-test", fingerprint: record.fingerprint) == record)
        #expect(try store.load(label: "pq-test") == nil)
        #expect(throws: KeyStoreError.notFound("pq-test")) { try store.delete(label: "pq-test", fingerprint: record.fingerprint) }
    }

    @Test func fingerprintIsUnpaddedSHA256() throws {
        let record = try sampleRecord()
        let digest = Data(SHA256.hash(data: record.publicKey)).base64EncodedString()
        #expect(digest.hasSuffix("="))
        #expect(record.fingerprint == "SHA256:" + digest.dropLast())
    }

    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable && !opensshBin.isEmpty, "SSH_ENCLAVE_AGENT_OPENSSH_BIN is unset"))
    func fingerprintMatchesSSHKeygen() throws {
        let agent = try Agent(signer: SoftwareCompositeSigner(), comment: "pq-key")
        let record = try sampleRecord(publicKey: agent.keyBlob)
        let pub = scratch.path("key.pub")
        try (agent.authorizedKeysLine + "\n").write(toFile: pub, atomically: true, encoding: .utf8)
        let keygen = URL(fileURLWithPath: opensshBin).appendingPathComponent("ssh-keygen").path
        let out = try run(keygen, ["-lf", pub], env: ["HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"])
        #expect(out.status == 0, "\(out.stderr)")
        #expect(out.stdout.split(separator: " ").dropFirst().first.map(String.init) == record.fingerprint)
    }
}
