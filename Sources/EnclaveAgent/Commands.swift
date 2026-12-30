import Foundation

public enum CommandError: Error, Equatable, CustomStringConvertible {
    case unknownCommand
    case unknownFlag(String, String)
    case missingValue(String)
    case needsOne(String, String)
    case needsLabel(String)
    case badValue(String)

    public var description: String {
        switch self {
        case .unknownCommand: return "no such command"
        case let .unknownFlag(command, flag): return "\(command) does not take \(flag)"
        case let .missingValue(flag): return "\(flag) needs a value"
        case let .needsOne(command, flag): return "\(command) needs one \(flag)"
        case let .needsLabel(command): return "\(command) needs --label"
        case let .badValue(msg): return msg
        }
    }

    /// Whether the usage text should follow the message.
    public var showsUsage: Bool {
        if case .badValue = self { return false }
        return true
    }
}

/// A command and its flag values, in the order given.
public struct ParsedCommand: Equatable, Sendable {
    public static let flagsByCommand: [String: Set<String>] = [
        "public-key": ["--label"],
        "serve": ["--label", "--cert"],
        "create": ["--label", "--type", "--auth"],
        "list": [],
        "delete": ["--label", "--fingerprint"],
    ]

    public let name: String
    public let values: [String: [String]]

    /// Parses the arguments after the program name.
    public init(_ arguments: [String]) throws {
        guard let name = arguments.first, let allowed = Self.flagsByCommand[name] else { throw CommandError.unknownCommand }
        var args = Array(arguments.dropFirst())
        var values: [String: [String]] = [:]
        while !args.isEmpty {
            let flag = args.removeFirst()
            guard allowed.contains(flag) else { throw CommandError.unknownFlag(name, flag) }
            guard let value = args.first, !value.hasPrefix("--") else { throw CommandError.missingValue(flag) }
            args.removeFirst()
            values[flag, default: []].append(value)
        }
        self.name = name
        self.values = values
    }

    /// The one value of `flag`.
    public func single(_ flag: String) throws -> String {
        guard let v = values[flag], v.count == 1 else { throw CommandError.needsOne(name, flag) }
        return v[0]
    }

    /// One or more labels.
    public func labels() throws -> [String] {
        guard let v = values["--label"], !v.isEmpty else { throw CommandError.needsLabel(name) }
        return v
    }
}

/// The `create`, `list`, and `delete` commands over a store.
public struct KeyCommands {
    public let store: KeyStore
    /// Makes a key from a label, type, and auth.
    let makeKey: (String, String, KeyAuth) throws -> KeyRecord
    /// Throws `EnclaveSignerError.notFound` when no `sc_auth` identity has the label.
    let findIdentity: (String) throws -> Void
    let hasMLDSA: Bool

    public init(
        store: KeyStore,
        makeKey: @escaping (String, String, KeyAuth) throws -> KeyRecord = { try createKey(label: $0, type: $1, auth: $2) },
        findIdentity: @escaping (String) throws -> Void = { _ = try EnclaveSigner(label: $0) },
        hasMLDSA: Bool = KeyCommands.macOS26
    ) {
        self.store = store
        self.makeKey = makeKey
        self.findIdentity = findIdentity
        self.hasMLDSA = hasMLDSA
    }

    public static let macOS26: Bool = {
        if #available(macOS 26, *) { return true }
        return false
    }()

    static let authNames: [KeyAuth: String] = [.bio: "Touch ID", .presence: "Touch ID or password", .none: "no prompt"]

    /// The `authorized_keys` line, and a summary for stderr.
    public func create(_ command: ParsedCommand) throws -> (line: String, summary: String) {
        let label = try command.single("--label")
        let type = try command.single("--type")
        let authName = try command.single("--auth")
        guard KeyRecord.types.contains(type) else {
            throw CommandError.badValue("--type is \(KeyRecord.types.joined(separator: " or ")), not \"\(type)\"")
        }
        guard let auth = KeyAuth(rawValue: authName) else {
            throw CommandError.badValue("--auth is bio, presence, or none, not \"\(authName)\"")
        }
        if type == MLDSA87P384Key.keyType, !hasMLDSA {
            throw CommandError.badValue("\(type) needs macOS 26 or later for ML-DSA-87 in the Secure Enclave")
        }
        try KeyStore.validate(label: label)
        if try store.load(label: label) != nil { throw KeyStoreError.exists(label) }
        do {
            try findIdentity(label)
            throw CommandError.badValue("label \"\(label)\" already names an sc_auth identity")
        } catch EnclaveSignerError.notFound {}
        let record = try makeKey(label, type, auth)
        try store.create(record)
        return (
            "\(record.type) \(record.publicKey.base64EncodedString()) \(label)",
            "created \(record.type) key \(label) (\(Self.authNames[auth]!)), \(record.fingerprint)"
        )
    }

    /// One line per record.
    public func list() throws -> [String] {
        let records = try store.list()
        let width = records.map(\.label.count).max() ?? 0
        let typeWidth = KeyRecord.types.map(\.count).max()!
        let authWidth = KeyAuth.allCases.map(\.rawValue.count).max()!
        let pad = { (s: String, n: Int) in s.padding(toLength: max(n, s.count), withPad: " ", startingAt: 0) }
        return records.map { r in
            let date = r.created.formatted(Date.ISO8601FormatStyle().year().month().day())
            return [pad(r.label, width), pad(r.type, typeWidth), pad(r.auth.rawValue, authWidth), r.fingerprint, date]
                .joined(separator: "  ")
        }
    }

    /// A summary for stderr.
    public func delete(_ command: ParsedCommand) throws -> String {
        let label = try command.single("--label")
        let record = try store.delete(label: label, fingerprint: command.single("--fingerprint"))
        return "deleted \(label) (\(record.fingerprint)); a running agent keeps serving it until it restarts"
    }
}
