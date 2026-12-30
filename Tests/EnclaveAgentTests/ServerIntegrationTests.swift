import CryptoKit
import Darwin
import Foundation
import Testing

@testable import EnclaveAgent

struct Output {
    let status: Int32
    let stdout: String
    let stderr: String
}

func run(_ tool: String, _ args: [String], env: [String: String], stdin: Data? = nil) throws -> Output {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: tool)
    p.arguments = args
    p.environment = env
    let out = Pipe(), err = Pipe(), input = Pipe()
    p.standardOutput = out
    p.standardError = err
    p.standardInput = input
    try p.run()
    if let stdin { input.fileHandleForWriting.write(stdin) }
    try input.fileHandleForWriting.close()
    let o = out.fileHandleForReading.readDataToEndOfFile()
    let e = err.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return Output(status: p.terminationStatus, stdout: String(decoding: o, as: UTF8.self), stderr: String(decoding: e, as: UTF8.self))
}

/// A temp directory with a short path for the socket.
final class Scratch {
    let dir: URL
    init() throws {
        dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("sea-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        chmod(dir.path, 0o700) // Server.bind's umask is process-wide
    }
    func path(_ name: String) -> String { dir.appendingPathComponent(name).path }
    deinit { try? FileManager.default.removeItem(at: dir) }
}

/// Runs `serve()` on a background thread.
final class Running: @unchecked Sendable {
    let server: Server
    private let done = DispatchSemaphore(value: 0)
    private(set) var error: Error?

    init(_ server: Server) throws {
        signal(SIGPIPE, SIG_IGN)
        self.server = server
        try server.bind()
        Thread.detachNewThread { [self] in
            do { try server.serve() } catch { self.error = error }
            done.signal()
        }
    }

    func stop() -> Bool {
        server.close()
        return done.wait(timeout: .now() + 5) == .success
    }
}

@Test func sshToolsTalkToTheAgent() throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")
    try #require(socket.utf8.count < 104)
    let certFile = scratch.path("key-cert.pub")

    let signer = SoftwareP384Signer()
    let agent = try Agent(signer: signer, comment: "test-key", certificates: { readCertificates(path: certFile) })
    let running = try Running(Server(agent: agent, path: socket))
    let env = ["SSH_AUTH_SOCK": socket, "HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"]

    var st = stat()
    #expect(lstat(socket, &st) == 0)
    #expect(st.st_mode & S_IFMT == S_IFSOCK)
    #expect(st.st_mode & 0o777 == 0o600)

    let list = try run("/usr/bin/ssh-add", ["-L"], env: env)
    #expect(list.status == 0, "\(list.stderr)")
    #expect(list.stdout == agent.authorizedKeysLine + "\n")

    let now = UInt64(Date().timeIntervalSince1970)
    let cert = try makeCert(point: signer.publicPoint, validAfter: now - 60, validBefore: now + 3600)
    try (certLine(cert) + "\n").write(toFile: certFile, atomically: true, encoding: .utf8)
    let withCert = try run("/usr/bin/ssh-add", ["-L"], env: env)
    #expect(withCert.status == 0, "\(withCert.stderr)")
    #expect(withCert.stdout == agent.authorizedKeysLine + "\n" + certLine(cert, comment: "test-key certificate") + "\n")

    let bad = try makeCert(point: signer.publicPoint, validAfter: now - 60, validBefore: now + 3600)
    try [certLine(bad.dropLast()), certLine(bad + Data([0])), certLine(cert)].joined(separator: "\n")
        .write(toFile: certFile, atomically: true, encoding: .utf8)
    let withBad = try run("/usr/bin/ssh-add", ["-L"], env: env)
    #expect(withBad.status == 0, "\(withBad.stderr)")
    #expect(withBad.stdout == agent.authorizedKeysLine + "\n" + certLine(cert, comment: "test-key certificate") + "\n")

    try "".write(toFile: certFile, atomically: true, encoding: .utf8)
    #expect(try run("/usr/bin/ssh-add", ["-L"], env: env).stdout == agent.authorizedKeysLine + "\n")

    let pub = scratch.path("key.pub")
    let message = scratch.path("message")
    try (agent.authorizedKeysLine + "\n").write(toFile: pub, atomically: true, encoding: .utf8)
    try "signed through the agent\n".write(toFile: message, atomically: true, encoding: .utf8)
    let sign = try run("/usr/bin/ssh-keygen", ["-Y", "sign", "-f", pub, "-n", "file", message], env: env)
    #expect(sign.status == 0, "\(sign.stderr)")

    let allowed = scratch.path("allowed_signers")
    try "test@example \(agent.authorizedKeysLine)\n".write(toFile: allowed, atomically: true, encoding: .utf8)
    let verify = try run(
        "/usr/bin/ssh-keygen",
        ["-Y", "verify", "-f", allowed, "-I", "test@example", "-n", "file", "-s", message + ".sig"],
        env: env,
        stdin: try Data(contentsOf: URL(fileURLWithPath: message))
    )
    #expect(verify.status == 0, "\(verify.stderr)")
    #expect(verify.stdout.contains("Good \"file\" signature"))

    #expect(running.stop())
    #expect(running.error == nil)
    #expect(lstat(socket, &st) != 0)
}

@Test func sshToolsPickAKeyOnASharedSocket() throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")
    try #require(socket.utf8.count < 104)
    let certFile = scratch.path("key-cert.pub")

    let a = SoftwareP384Signer(), b = SoftwareP384Signer()
    let agent = try Agent(
        keys: [AgentKey(signer: a, comment: "key-a"), AgentKey(signer: b, comment: "key-b")],
        certificates: { readCertificates(path: certFile) }
    )
    let (lineA, lineB) = (agent.authorizedKeysLines[0], agent.authorizedKeysLines[1])
    let running = try Running(Server(agent: agent, path: socket))
    let env = ["SSH_AUTH_SOCK": socket, "HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"]

    let now = UInt64(Date().timeIntervalSince1970)
    let certB = try makeCert(point: b.publicPoint, validAfter: now - 60, validBefore: now + 3600)
    try (certLine(certB) + "\n").write(toFile: certFile, atomically: true, encoding: .utf8)
    let list = try run("/usr/bin/ssh-add", ["-L"], env: env)
    #expect(list.status == 0, "\(list.stderr)")
    #expect(list.stdout == [lineA, lineB, certLine(certB, comment: "key-b certificate")].joined(separator: "\n") + "\n")

    let message = scratch.path("message")
    try "signed by one of two keys\n".write(toFile: message, atomically: true, encoding: .utf8)
    for (name, line, otherLine) in [("a", lineA, lineB), ("b", lineB, lineA)] {
        let pub = scratch.path("key-\(name).pub")
        try (line + "\n").write(toFile: pub, atomically: true, encoding: .utf8)
        try? FileManager.default.removeItem(atPath: message + ".sig")
        let sign = try run("/usr/bin/ssh-keygen", ["-Y", "sign", "-f", pub, "-n", "file", message], env: env)
        #expect(sign.status == 0, "\(sign.stderr)")

        for (signerLine, good) in [(line, true), (otherLine, false)] {
            let allowed = scratch.path("allowed_signers")
            try "test@example \(signerLine)\n".write(toFile: allowed, atomically: true, encoding: .utf8)
            let verify = try run(
                "/usr/bin/ssh-keygen",
                ["-Y", "verify", "-f", allowed, "-I", "test@example", "-n", "file", "-s", message + ".sig"],
                env: env,
                stdin: try Data(contentsOf: URL(fileURLWithPath: message))
            )
            #expect((verify.status == 0) == good, "key-\(name): \(verify.stderr)")
        }
    }

    #expect(running.stop())
    #expect(running.error == nil)
}

@Test func serveWithoutBindThrows() throws {
    let agent = try Agent(signer: SoftwareP384Signer(), comment: "test-key")
    #expect {
        try Server(agent: agent, path: "/nonexistent/a.sock").serve()
    } throws: { error in
        if case ServerError.notBound = error { return true }
        return false
    }
}

@Test func refusesToStealALiveSocket() throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")
    let agent = try Agent(signer: SoftwareP384Signer(), comment: "test-key")
    let running = try Running(Server(agent: agent, path: socket))
    #expect {
        try Server(agent: agent, path: socket).bind()
    } throws: { error in
        if case ServerError.alreadyInUse = error { return true }
        return false
    }
    let env = ["SSH_AUTH_SOCK": socket, "HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"]
    #expect(try run("/usr/bin/ssh-add", ["-L"], env: env).status == 0)
    #expect(running.stop())
}

@Test func replacesAStaleSocket() throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")

    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &addr.sun_path) { buf in
        buf.copyBytes(from: socket.utf8)
        buf[socket.utf8.count] = 0
    }
    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    let code = errno
    try #require(rc == 0, "bind: \(String(cString: strerror(code)))")
    Darwin.close(fd)

    let agent = try Agent(signer: SoftwareP384Signer(), comment: "test-key")
    let running = try Running(Server(agent: agent, path: socket))
    let env = ["SSH_AUTH_SOCK": socket, "HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"]
    #expect(try run("/usr/bin/ssh-add", ["-L"], env: env).stdout == agent.authorizedKeysLine + "\n")
    #expect(running.stop())
}

@Test func refusesToReplaceARegularFile() throws {
    let scratch = try Scratch()
    let path = scratch.path("a.sock")
    try "keep me".write(toFile: path, atomically: true, encoding: .utf8)
    let agent = try Agent(signer: SoftwareP384Signer(), comment: "test-key")
    #expect {
        try Server(agent: agent, path: path).bind()
    } throws: { error in
        if case ServerError.notASocket = error { return true }
        return false
    }
    #expect(try String(contentsOfFile: path, encoding: .utf8) == "keep me")
}

@Test func rejectsLongSocketPath() throws {
    let agent = try Agent(signer: SoftwareP384Signer(), comment: "test-key")
    let path = "/tmp/" + String(repeating: "a", count: 110)
    #expect {
        try Server(agent: agent, path: path).bind()
    } throws: { error in
        if case ServerError.pathTooLong = error { return true }
        return false
    }
}

/// Returns a client socket connected to `path`, or -1 with `errno` set.
func connectClient(_ path: String) -> Int32 {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &addr.sun_path) { buf in
        buf.copyBytes(from: path.utf8)
        buf[path.utf8.count] = 0
    }
    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    if rc == 0 { return fd }
    let code = errno
    Darwin.close(fd)
    errno = code
    return -1
}

@Test(arguments: [0, Server.maxMessage + 1])
func dropsAndLogsMessagesOfABadLength(length: Int) throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")
    let logs = LogLines()
    let agent = try Agent(signer: SoftwareP384Signer(), comment: "test-key")
    let running = try Running(Server(agent: agent, path: socket, log: logs.append))

    let fd = connectClient(socket)
    try #require(fd >= 0)
    defer { Darwin.close(fd) }

    var w = WireWriter()
    w.uint32(UInt32(length))
    w.byte(11)
    _ = w.data.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) }
    var b: UInt8 = 0
    #expect(read(fd, &b, 1) <= 0)
    #expect(running.stop())
    #expect(logs.lines == ["closed a connection that sent a message of \(length) bytes"])
}

@Test func disconnectLogsNothing() throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")
    let logs = LogLines()
    let agent = try Agent(signer: SoftwareP384Signer(), comment: "test-key")
    let running = try Running(Server(agent: agent, path: socket, log: logs.append))
    let env = ["SSH_AUTH_SOCK": socket, "HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"]
    #expect(try run("/usr/bin/ssh-add", ["-L"], env: env).status == 0)
    #expect(running.stop())
    #expect(logs.lines.isEmpty)
}

@Test func holdsManyPendingConnections() throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")
    let server = Server(agent: try Agent(signer: SoftwareP384Signer(), comment: "test-key"), path: socket)
    try server.bind()
    let clients = (0..<40).map { _ in connectClient(socket) }
    #expect(clients.allSatisfy { $0 >= 0 })
    clients.filter { $0 >= 0 }.forEach { Darwin.close($0) }
    server.close()
    try server.serve()
}

/// Sends one request on a connected socket and returns the reply body.
func roundTrip(_ fd: Int32, _ body: Data) throws -> Data {
    var w = WireWriter()
    w.string(body)
    let stream = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
    try stream.write(contentsOf: w.data)
    let read = { (count: Int) -> Data in
        var got = Data()
        while got.count < count {
            guard let part = try stream.read(upToCount: count - got.count), !part.isEmpty else { throw WireError.truncated }
            got += part
        }
        return got
    }
    var header = WireReader(try read(4))
    return try read(Int(header.uint32()))
}

@Test func servesConcurrentClients() throws {
    let scratch = try Scratch()
    let socket = scratch.path("a.sock")
    let signers = [SoftwareP384Signer(), SoftwareP384Signer()]
    let agent = try Agent(keys: [
        AgentKey(signer: signers[0], comment: "key-a"),
        AgentKey(signer: signers[1], comment: "key-b"),
    ])
    let running = try Running(Server(agent: agent, path: socket))

    let failures = LogLines()
    let firstReply = DispatchGroup(), finished = DispatchGroup()
    for client in 0..<12 {
        firstReply.enter()
        finished.enter()
        Thread.detachNewThread {
            defer { finished.leave() }
            let fd = connectClient(socket)
            defer { Darwin.close(fd) }
            // Several requests share one connection.
            for round in 0..<5 {
                do {
                    let ids = try parseIdentities(roundTrip(fd, Data([11])))
                    let i = (client + round) % 2
                    let message = Data("client \(client) round \(round)".utf8)
                    let sig = try parseSignature(roundTrip(fd, signRequest(blob: ids[i].0, data: message)))
                    if ids.count != 2 || !signers[i].key.publicKey.isValidSignature(sig, for: SHA384.hash(data: message)) {
                        failures.append("client \(client) round \(round) got a bad reply")
                    }
                } catch {
                    failures.append("client \(client) round \(round): \(error)")
                }
                // Every client holds its connection until all have a reply.
                if round == 0 {
                    firstReply.leave()
                    if firstReply.wait(timeout: .now() + 10) != .success {
                        failures.append("client \(client) was not served alongside the others")
                    }
                }
            }
        }
    }
    #expect(finished.wait(timeout: .now() + 60) == .success)
    #expect(failures.lines.isEmpty)
    #expect(running.stop())
    #expect(running.error == nil)
}

/// OpenSSH 10.7 or later, which knows `ssh-mldsa87-p384`.
let opensshBin = ProcessInfo.processInfo.environment["SSH_ENCLAVE_AGENT_OPENSSH_BIN"] ?? ""

extension MLDSA87P384Tests {
    @available(macOS 26, *)
    @Test(.enabled(if: mldsaAvailable && !opensshBin.isEmpty, "SSH_ENCLAVE_AGENT_OPENSSH_BIN is unset"))
    func openSSHToolsUseTheCompositeKey() throws {
        let tool = { (name: String) in URL(fileURLWithPath: opensshBin).appendingPathComponent(name).path }
        let scratch = try Scratch()
        let socket = scratch.path("a.sock")
        try #require(socket.utf8.count < 104)
        let certFile = scratch.path("key-cert.pub")

        let agent = try Agent(
            signer: SoftwareCompositeSigner(),
            comment: "pq-key",
            certificates: { readCertificates(path: certFile) }
        )
        let running = try Running(Server(agent: agent, path: socket))
        let env = ["SSH_AUTH_SOCK": socket, "HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"]

        let list = try run(tool("ssh-add"), ["-L"], env: env)
        #expect(list.status == 0, "\(list.stderr)")
        #expect(list.stdout == agent.authorizedKeysLine + "\n")

        let pub = scratch.path("key.pub")
        let message = scratch.path("message")
        let messageData = Data("signed with ML-DSA-87 and P-384\n".utf8)
        try (agent.authorizedKeysLine + "\n").write(toFile: pub, atomically: true, encoding: .utf8)
        try messageData.write(to: URL(fileURLWithPath: message))
        let sign = try run(tool("ssh-keygen"), ["-Y", "sign", "-f", pub, "-n", "file", message], env: env)
        #expect(sign.status == 0, "\(sign.stderr)")

        let allowed = scratch.path("allowed_signers")
        try "someone@example.com \(agent.authorizedKeysLine)\n".write(toFile: allowed, atomically: true, encoding: .utf8)
        let verifyArgs = ["-Y", "verify", "-f", allowed, "-I", "someone@example.com", "-n", "file", "-s", message + ".sig"]
        let verify = try run(tool("ssh-keygen"), verifyArgs, env: env, stdin: messageData)
        #expect(verify.status == 0, "\(verify.stderr)")
        #expect(verify.stdout.contains("Good \"file\" signature"))
        let tampered = try run(tool("ssh-keygen"), verifyArgs, env: env, stdin: Data("changed\n".utf8))
        #expect(tampered.status != 0)

        let ca = scratch.path("ca")
        let caKey = try run(tool("ssh-keygen"), ["-q", "-t", "ed25519", "-N", "", "-C", "test-ca", "-f", ca], env: env)
        try #require(caKey.status == 0, "\(caKey.stderr)")
        let issue = try run(tool("ssh-keygen"), ["-q", "-s", ca, "-I", "id", "-n", "someone", "-V", "+5m", pub], env: env)
        try #require(issue.status == 0, "\(issue.stderr)")

        let withCert = try run(tool("ssh-add"), ["-L"], env: env)
        #expect(withCert.status == 0, "\(withCert.stderr)")
        let lines = withCert.stdout.split(separator: "\n").map(String.init)
        #expect(lines.count == 2)
        #expect(lines.first == agent.authorizedKeysLine)
        #expect(lines.last?.hasPrefix("\(MLDSA87P384Key.certType) ") == true)
        #expect(lines.last?.hasSuffix(" pq-key certificate") == true)

        try FileManager.default.removeItem(atPath: message + ".sig")
        let certSign = try run(tool("ssh-keygen"), ["-Y", "sign", "-f", certFile, "-n", "file", message], env: env)
        #expect(certSign.status == 0, "\(certSign.stderr)")

        #expect(running.stop())
        #expect(running.error == nil)
    }
}
