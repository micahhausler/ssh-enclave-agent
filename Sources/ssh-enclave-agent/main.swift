import EnclaveAgent
import Foundation

let usage = """
usage:
  ssh-enclave-agent create --label LABEL --type ecdsa-sha2-nistp384|ssh-mldsa87-p384 --auth bio|presence|none
  ssh-enclave-agent list
  ssh-enclave-agent delete --label LABEL --fingerprint SHA256:...
  ssh-enclave-agent public-key --label LABEL...
  ssh-enclave-agent serve --label LABEL... [--cert PATH]...
  ssh-enclave-agent --version

Each label is a key that create made, or an sc_auth Secure Enclave identity.
ssh-mldsa87-p384 keys need macOS 26 or later, and serve listens on ~/.ssh/enclave-agent.sock.
"""

func fail(_ msg: String) -> Never {
    try? FileHandle.standardError.write(contentsOf: Data("ssh-enclave-agent: \(msg)\n".utf8))
    exit(1)
}

func note(_ msg: String) {
    try? FileHandle.standardError.write(contentsOf: Data("ssh-enclave-agent: \(msg)\n".utf8))
}

enum Log {
    static let timestamps = Date.ISO8601FormatStyle()
}

func log(_ msg: String) {
    try? FileHandle.standardError.write(contentsOf: Data("\(Date().formatted(Log.timestamps)) \(msg)\n".utf8))
}

func expandTilde(_ path: String) -> String {
    (path as NSString).expandingTildeInPath
}

let socketPath = expandTilde("~/.ssh/enclave-agent.sock")
let store = KeyStore(
    directory: FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("ssh-enclave-agent/keys")
)

if Array(CommandLine.arguments.dropFirst()) == ["--version"] {
    print("ssh-enclave-agent \(enclaveAgentVersion)")
    exit(0)
}

let command: ParsedCommand
do {
    command = try ParsedCommand(Array(CommandLine.arguments.dropFirst()))
} catch let error as CommandError {
    fail(error == .unknownCommand ? usage : "\(error)\n\(usage)")
} catch {
    fail("\(error)")
}

func serveOrPrint() throws {
    let labels = try command.labels()
    let keys = try labels.map { label in
        try AgentKey(
            signer: resolveSigner(label: label, store: store, enclave: { try EnclaveSigner(label: $0, log: log) }, log: log),
            comment: label
        )
    }
    let paths = (command.values["--cert"] ?? []).map(expandTilde)
    let agent = try Agent(
        keys: keys,
        certificates: { paths.flatMap { readCertificates(path: $0, log: log) } },
        log: log
    )
    if command.name == "serve" {
        signal(SIGPIPE, SIG_IGN)
        let server = Server(agent: agent, path: socketPath, log: log)
        try server.bind()
        log("serving \(labels.joined(separator: ", ")) on \(socketPath)")
        try server.serve()
    } else {
        agent.authorizedKeysLines.forEach { print($0) }
    }
}

let commands = KeyCommands(store: store)
do {
    switch command.name {
    case "create":
        let created = try commands.create(command)
        print(created.line)
        note(created.summary)
    case "list":
        try commands.list().forEach { print($0) }
    case "delete":
        note(try commands.delete(command))
    default:
        try serveOrPrint()
    }
} catch let error as CommandError where error.showsUsage {
    fail("\(error)\n\(usage)")
} catch {
    fail("\(error)")
}
