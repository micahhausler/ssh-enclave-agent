import EnclaveAgent
import Foundation

let usage = """
usage:
  ssh-enclave-agent public-key [--label LABEL]
  ssh-enclave-agent serve --socket PATH [--label LABEL] [--cert PATH]...

The key is an sc_auth Secure Enclave identity (default label: ssh-p384):
  sc_auth create-ctk-identity -l ssh-p384 -k p-384-ne -t none
"""

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write(Data("ssh-enclave-agent: \(msg)\n".utf8))
    exit(1)
}

enum Log {
    static let timestamps = Date.ISO8601FormatStyle()
}

func log(_ msg: String) {
    FileHandle.standardError.write(Data("\(Date().formatted(Log.timestamps)) \(msg)\n".utf8))
}

func expandTilde(_ path: String) -> String {
    (path as NSString).expandingTildeInPath
}

let flagsByCommand: [String: Set<String>] = [
    "public-key": ["--label"],
    "serve": ["--label", "--socket", "--cert"],
]

var args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first, let allowed = flagsByCommand[command] else { fail(usage) }
args.removeFirst()

var label = "ssh-p384"
var socketPath: String?
var certPaths: [String] = []
while !args.isEmpty {
    let flag = args.removeFirst()
    guard allowed.contains(flag) else { fail("\(command) does not take \(flag)\n\(usage)") }
    guard !args.isEmpty else { fail("\(flag) needs a value\n\(usage)") }
    let value = args.removeFirst()
    switch flag {
    case "--label": label = value
    case "--socket": socketPath = expandTilde(value)
    case "--cert": certPaths.append(expandTilde(value))
    default: fail(usage)
    }
}
if command == "serve", socketPath == nil { fail("serve needs --socket\n\(usage)") }

do {
    let signer = try EnclaveSigner(label: label)
    let paths = certPaths
    let agent = try Agent(
        signer: signer,
        comment: label,
        certificates: { paths.flatMap(readCertificates(path:)) },
        log: log
    )
    if command == "serve", let socketPath {
        signal(SIGPIPE, SIG_IGN)
        let server = Server(agent: agent, path: socketPath, log: log)
        try server.bind()
        log("serving \(label) on \(socketPath)")
        try server.serve()
    } else {
        print(agent.authorizedKeysLine)
    }
} catch {
    fail("\(error)")
}
