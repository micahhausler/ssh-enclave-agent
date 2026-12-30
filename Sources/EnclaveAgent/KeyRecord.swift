import CryptoKit
import Darwin
import Foundation

/// What each signature waits for.
public enum KeyAuth: String, Codable, Sendable, CaseIterable {
    case none, bio, presence
}

/// The Secure Enclave handles and public key of one key that `create` made.
public struct KeyRecord: Codable, Equatable, Sendable {
    public static let currentVersion = 1
    /// Key types a record can hold.
    public static let types = [P384Key.keyType, MLDSA87P384Key.keyType]

    public let version: Int
    public let type: String
    public let label: String
    public let auth: KeyAuth
    public let created: Date
    /// SSH public key blob.
    public let publicKey: Data
    /// CryptoKit `dataRepresentation`; composite keys only.
    public let mldsa87: Data?
    /// Secure Enclave token object ID.
    public let p384: Data

    public init(type: String, label: String, auth: KeyAuth, created: Date, publicKey: Data, mldsa87: Data? = nil, p384: Data) {
        version = Self.currentVersion
        self.type = type
        self.label = label
        self.auth = auth
        self.created = created
        self.publicKey = publicKey
        self.mldsa87 = mldsa87
        self.p384 = p384
    }

    /// As `ssh-keygen -l` prints it.
    public var fingerprint: String { Self.fingerprint(of: publicKey) }

    public static func fingerprint(of blob: Data) -> String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }
}

public enum KeyStoreError: Error, Equatable, CustomStringConvertible {
    case badLabel(String)
    case exists(String)
    case badMode(String, UInt16)
    case unreadable(String, String)
    case fingerprintMismatch(String, actual: String, given: String)
    case notFound(String)
    case failed(String)

    public var description: String {
        switch self {
        case let .badLabel(label):
            return "label \"\(label)\" can't be used; labels have at most 64 letters, digits, \".\", \"_\", and \"-\", and don't start with \".\""
        case let .exists(label):
            return "label \"\(label)\" already names a key record"
        case let .badMode(path, mode):
            return "refusing key record \(path): mode \(Self.octal(mode)), expected 0600"
        case let .unreadable(path, why):
            return "refusing key record \(path): \(why)"
        case let .fingerprintMismatch(label, actual, given):
            return "\(label) has fingerprint \(actual), not \(given); nothing deleted"
        case let .notFound(label):
            return "no key record labeled \"\(label)\""
        case let .failed(msg):
            return msg
        }
    }

    private static func octal(_ mode: UInt16) -> String {
        let digits = String(mode, radix: 8)
        return String(repeating: "0", count: max(0, 4 - digits.count)) + digits
    }
}

/// A directory of `LABEL.json` key records, each mode 0600.
public struct KeyStore: Sendable {
    public let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    static let fileSuffix = ".json"

    public static func validate(label: String) throws {
        let chars = Array(label.utf8)
        let allowed = { (c: UInt8) in
            (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c == 0x2d || c == 0x5f || c == 0x2e
        }
        guard (1...64).contains(chars.count), chars[0] != UInt8(ascii: "."), chars.allSatisfy(allowed) else {
            throw KeyStoreError.badLabel(label)
        }
    }

    func path(for label: String) -> String {
        directory.appendingPathComponent(label + Self.fileSuffix).path
    }

    /// Writes a new record; never replaces one.
    public func create(_ record: KeyRecord) throws {
        try Self.validate(label: record.label)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        try tightenDirectory()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        encoder.dateEncodingStrategy = .iso8601
        let body = try encoder.encode(record) + Data("\n".utf8)

        let final = path(for: record.label)
        let temp = directory.appendingPathComponent(".\(record.label).\(UUID().uuidString).tmp").path
        let fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw Self.posixError("can't create \(temp)") }
        defer { unlink(temp) }
        do {
            defer { close(fd) }
            guard fchmod(fd, 0o600) == 0 else { throw Self.posixError("can't set the mode of \(temp)") }
            try FileHandle(fileDescriptor: fd, closeOnDealloc: false).write(contentsOf: body)
            guard fsync(fd) == 0 else { throw Self.posixError("can't sync \(temp)") }
        }
        guard link(temp, final) == 0 else {
            if errno == EEXIST { throw KeyStoreError.exists(record.label) }
            throw Self.posixError("can't write \(final)")
        }
        let dir = open(directory.path, O_RDONLY)
        if dir >= 0 {
            fsync(dir)
            close(dir)
        }
    }

    /// Sets an existing directory to 0700; refuses one that isn't a real directory of this user's.
    private func tightenDirectory() throws {
        let path = directory.path
        var st = stat()
        guard lstat(path, &st) == 0 else { throw Self.posixError("can't stat \(path)") }
        guard st.st_mode & S_IFMT == S_IFDIR else { throw KeyStoreError.failed("refusing key directory \(path): not a directory") }
        guard st.st_uid == getuid() else { throw KeyStoreError.failed("refusing key directory \(path): owned by uid \(st.st_uid)") }
        if st.st_mode & 0o7777 != 0o700, chmod(path, 0o700) != 0 {
            throw Self.posixError("can't set the mode of \(path)")
        }
    }

    /// The record for `label`, or nil when there is none.
    public func load(label: String) throws -> KeyRecord? {
        try Self.validate(label: label)
        let file = path(for: label)
        let fd = open(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        if fd < 0 {
            switch errno {
            case ENOENT: return nil
            case ELOOP: throw KeyStoreError.unreadable(file, "it is a symlink")
            default: throw Self.posixError("can't open \(file)")
            }
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var st = stat()
        guard fstat(fd, &st) == 0 else { throw Self.posixError("can't stat \(file)") }
        guard st.st_mode & S_IFMT == S_IFREG else { throw KeyStoreError.unreadable(file, "not a regular file") }
        guard st.st_uid == getuid() else { throw KeyStoreError.unreadable(file, "owned by uid \(st.st_uid)") }
        guard st.st_mode & 0o7777 == 0o600 else { throw KeyStoreError.badMode(file, UInt16(st.st_mode & 0o7777)) }
        let body = try handle.readToEnd() ?? Data()

        struct Header: Decodable { let version: Int; let type: String }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let record: KeyRecord
        do {
            let header = try decoder.decode(Header.self, from: body)
            guard header.version == KeyRecord.currentVersion else {
                throw KeyStoreError.unreadable(file, "unknown version \(header.version)")
            }
            guard KeyRecord.types.contains(header.type) else {
                throw KeyStoreError.unreadable(file, "unknown key type \"\(header.type)\"")
            }
            record = try decoder.decode(KeyRecord.self, from: body)
        } catch let error as KeyStoreError {
            throw error
        } catch {
            throw KeyStoreError.unreadable(file, "not a valid record")
        }
        guard record.label == label else {
            throw KeyStoreError.unreadable(file, "it holds label \"\(record.label)\"")
        }
        if let why = Self.problem(with: record) { throw KeyStoreError.unreadable(file, why) }
        return record
    }

    /// Every record, sorted by label.
    public func list() throws -> [KeyRecord] {
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        } catch CocoaError.fileReadNoSuchFile {
            return []
        }
        return try names
            .filter { $0.hasSuffix(Self.fileSuffix) && !$0.hasPrefix(".") }
            .map { String($0.dropLast(Self.fileSuffix.count)) }
            .sorted()
            .map { label in
                guard (try? Self.validate(label: label)) != nil else {
                    throw KeyStoreError.unreadable(path(for: label), "its name is not a valid label")
                }
                guard let record = try load(label: label) else { throw KeyStoreError.notFound(label) }
                return record
            }
    }

    /// Removes the record when its fingerprint is `fingerprint`.
    @discardableResult
    public func delete(label: String, fingerprint: String) throws -> KeyRecord {
        guard let record = try load(label: label) else { throw KeyStoreError.notFound(label) }
        guard record.fingerprint == fingerprint else {
            throw KeyStoreError.fingerprintMismatch(label, actual: record.fingerprint, given: fingerprint)
        }
        guard unlink(path(for: label)) == 0 else { throw Self.posixError("can't delete \(path(for: label))") }
        return record
    }

    /// Why the record's fields don't fit its type, or nil when they do.
    static func problem(with record: KeyRecord) -> String? {
        let keyMatches: Bool
        switch record.type {
        case MLDSA87P384Key.keyType:
            guard record.mldsa87 != nil else { return "it has no ML-DSA-87 key" }
            keyMatches = (try? MLDSA87P384Key.components(inKeyBlob: record.publicKey)) != nil
        default:
            guard record.mldsa87 == nil else { return "it has an ML-DSA-87 key" }
            let point = try? P384Key.point(inKeyBlob: record.publicKey)
            keyMatches = point.flatMap { try? P384Key.publicKeyBlob(x963: $0) } == record.publicKey
        }
        return keyMatches ? nil : "its public key is not an \(record.type) key"
    }

    private static func posixError(_ what: String) -> KeyStoreError {
        let code = errno
        return .failed("\(what): \(String(cString: strerror(code)))")
    }
}

public enum LabelError: Error, Equatable, CustomStringConvertible {
    case namesBoth(String)
    case needsMacOS26(String)

    public var description: String {
        switch self {
        case let .namesBoth(label):
            return "label \"\(label)\" names both an sc_auth identity and a key record; rename one"
        case let .needsMacOS26(label):
            return "key \"\(label)\" needs macOS 26 or later for ML-DSA-87 in the Secure Enclave"
        }
    }
}

/// Makes a new Secure Enclave key of `type` and returns its record.
public func createKey(label: String, type: String, auth: KeyAuth, now: Date = Date()) throws -> KeyRecord {
    switch type {
    case P384Key.keyType:
        return try EnclaveP384Signer.create(label: label, auth: auth, now: now)
    case MLDSA87P384Key.keyType:
        guard #available(macOS 26, *) else { throw LabelError.needsMacOS26(label) }
        return try EnclaveCompositeSigner.create(label: label, auth: auth, now: now)
    default:
        throw KeyStoreError.failed("unknown key type \"\(type)\"")
    }
}

/// The signer for a key record.
public func recordSigner(_ record: KeyRecord, log: @escaping @Sendable (String) -> Void) throws -> any KeySigner {
    guard record.type == MLDSA87P384Key.keyType else { return try EnclaveP384Signer(record: record, log: log) }
    guard #available(macOS 26, *) else { throw LabelError.needsMacOS26(record.label) }
    return try EnclaveCompositeSigner(record: record, log: log)
}

/// The key `label` names: a key record or an `sc_auth` identity, never both.
public func resolveSigner(
    label: String,
    store: KeyStore,
    enclave: (String) throws -> any KeySigner,
    record recordSigner: (KeyRecord) throws -> any KeySigner
) throws -> any KeySigner {
    // sc_auth labels may use characters that record labels don't.
    guard (try? KeyStore.validate(label: label)) != nil, let record = try store.load(label: label) else {
        return try enclave(label)
    }
    do {
        _ = try enclave(label)
        throw LabelError.namesBoth(label)
    } catch EnclaveSignerError.notFound {
        return try recordSigner(record)
    }
}

public func resolveSigner(
    label: String,
    store: KeyStore,
    enclave: (String) throws -> any KeySigner,
    log: @escaping @Sendable (String) -> Void = { _ in }
) throws -> any KeySigner {
    try resolveSigner(label: label, store: store, enclave: enclave, record: { try recordSigner($0, log: log) })
}
