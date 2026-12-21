import EnclaveAgent
import Foundation

let usage = """
usage:
  ssh-enclave-agent public-key --label LABEL...
  ssh-enclave-agent serve --label LABEL... [--cert PATH]...

Each label is an sc_auth Secure Enclave identity:
  sc_auth create-ctk-identity -l LABEL -k p-384-ne -t none
serve listens on ~/.ssh/enclave-agent.sock.
"""

func fail(_ msg: String) -> Never {
    try? FileHandle.standardError.write(contentsOf: Data("ssh-enclave-agent: \(msg)\n".utf8))
    exit(1)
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

let flagsByCommand: [String: Set<String>] = [
    "public-key": ["--label"],
    "serve": ["--label", "--cert"],
]

var args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first, let allowed = flagsByCommand[command] else { fail(usage) }
args.removeFirst()

var labels: [String] = []
var certPaths: [String] = []
while !args.isEmpty {
    let flag = args.removeFirst()
    guard allowed.contains(flag) else { fail("\(command) does not take \(flag)\n\(usage)") }
    guard !args.isEmpty else { fail("\(flag) needs a value\n\(usage)") }
    let value = args.removeFirst()
    switch flag {
    case "--label": labels.append(value)
    case "--cert": certPaths.append(expandTilde(value))
    default: fail(usage)
    }
}
if labels.isEmpty { fail("\(command) needs --label\n\(usage)") }

do {
    let keys = try labels.map { try AgentKey(signer: EnclaveSigner(label: $0, log: log), comment: $0) }
    let paths = certPaths
    let agent = try Agent(
        keys: keys,
        certificates: { paths.flatMap { readCertificates(path: $0, log: log) } },
        log: log
    )
    if command == "serve" {
        signal(SIGPIPE, SIG_IGN)
        let server = Server(agent: agent, path: socketPath, log: log)
        try server.bind()
        log("serving \(labels.joined(separator: ", ")) on \(socketPath)")
        try server.serve()
    } else {
        agent.authorizedKeysLines.forEach { print($0) }
    }
} catch {
    fail("\(error)")
}
