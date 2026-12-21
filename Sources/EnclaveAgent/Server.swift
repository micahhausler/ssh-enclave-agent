import Darwin
import Foundation

public enum ServerError: Error, CustomStringConvertible {
    case system(String, Int32)
    case pathTooLong(String)
    case notASocket(String)
    case alreadyInUse(String)
    case notBound

    public var description: String {
        switch self {
        case let .system(call, code): return "\(call): \(String(cString: strerror(code)))"
        case let .pathTooLong(path): return "socket path is too long: \(path)"
        case let .notASocket(path): return "refusing to replace \(path): it exists and is not a socket"
        case let .alreadyInUse(path): return "another agent is already listening on \(path)"
        case .notBound: return "serve() needs a successful bind() first"
        }
    }
}

/// Serves an `Agent` on a Unix socket that only this user can reach.
public final class Server: @unchecked Sendable {
    static let maxMessage = 256 * 1024
    private static let umaskLock = NSLock()

    let agent: Agent
    let path: String
    let log: @Sendable (String) -> Void
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var wakeFDs: [Int32] = [-1, -1]
    private var closed = false

    public init(agent: Agent, path: String, log: @escaping @Sendable (String) -> Void = { _ in }) {
        self.agent = agent
        self.path = path
        self.log = log
    }

    /// Binds the socket. Call `serve()` afterwards to accept connections.
    public func bind() throws {
        var addr = try Self.address(path)
        try removeStaleSocket(&addr)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ServerError.system("socket", errno) }

        let rc = Self.umaskLock.withLock {
            let old = umask(0o177)
            defer { umask(old) }
            return withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
        }
        guard rc == 0 else {
            let code = errno
            Darwin.close(fd)
            throw ServerError.system("bind", code)
        }
        guard listen(fd, 128) == 0 else {
            let code = errno
            Darwin.close(fd)
            throw ServerError.system("listen", code)
        }
        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else {
            let code = errno
            Darwin.close(fd)
            throw ServerError.system("pipe", code)
        }
        lock.withLock {
            listenFD = fd
            wakeFDs = pipeFDs
        }
    }

    /// Accepts connections until `close()`.
    public func serve() throws {
        let (fd, wake, isClosed) = lock.withLock { (listenFD, wakeFDs[0], closed) }
        guard fd >= 0, wake >= 0, !isClosed else { throw ServerError.notBound }
        defer { shutdown() }
        var fds = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                   pollfd(fd: wake, events: Int16(POLLIN), revents: 0)]
        while true {
            if poll(&fds, 2, -1) < 0 {
                if errno == EINTR { continue }
                throw ServerError.system("poll", errno)
            }
            if fds[1].revents != 0 { return }
            guard fds[0].revents != 0 else { continue }
            let conn = accept(fd, nil, nil)
            if conn < 0 {
                if errno == EINTR || errno == ECONNABORTED { continue }
                throw ServerError.system("accept", errno)
            }
            guard peerIsCurrentUser(conn) else {
                log("rejected a connection from another user")
                Darwin.close(conn)
                continue
            }
            Thread.detachNewThread { [self] in
                handle(connection: conn)
                Darwin.close(conn)
            }
        }
    }

    /// Stops `serve()` and removes the socket.
    public func close() {
        lock.withLock {
            guard !closed, wakeFDs[1] >= 0 else { return }
            var b: UInt8 = 0
            _ = write(wakeFDs[1], &b, 1)
        }
    }

    private func shutdown() {
        lock.withLock {
            guard !closed else { return }
            closed = true
            Darwin.close(listenFD)
            Darwin.close(wakeFDs[0])
            Darwin.close(wakeFDs[1])
            listenFD = -1
            wakeFDs = [-1, -1]
            unlink(path)
        }
    }

    private static func address(_ path: String) throws -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard path.utf8.count < capacity else { throw ServerError.pathTooLong(path) }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.copyBytes(from: path.utf8)
            buf[path.utf8.count] = 0
        }
        return addr
    }

    /// Unlinks a leftover socket that nothing answers on.
    private func removeStaleSocket(_ addr: inout sockaddr_un) throws {
        var st = stat()
        guard lstat(path, &st) == 0 else { return }
        guard st.st_mode & S_IFMT == S_IFSOCK else { throw ServerError.notASocket(path) }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ServerError.system("socket", errno) }
        defer { Darwin.close(fd) }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc == 0 { throw ServerError.alreadyInUse(path) }
        guard errno == ECONNREFUSED || errno == ENOENT else { throw ServerError.system("connect", errno) }
        unlink(path)
    }

    private func peerIsCurrentUser(_ fd: Int32) -> Bool {
        var uid: uid_t = 0
        var gid: gid_t = 0
        return getpeereid(fd, &uid, &gid) == 0 && uid == geteuid()
    }

    private func handle(connection fd: Int32) {
        while let header = readExactly(fd, 4) {
            let length = header.reduce(0) { $0 << 8 | Int($1) }
            guard length > 0, length <= Self.maxMessage else {
                log("closed a connection that sent a message of \(length) bytes")
                return
            }
            guard let body = readExactly(fd, length) else { return }
            var w = WireWriter()
            w.string(agent.handle(body))
            guard writeAll(fd, w.data) else { return }
        }
    }

    private func readExactly(_ fd: Int32, _ count: Int) -> Data? {
        var buf = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, count - got) }
            if n < 0, errno == EINTR { continue }
            if n <= 0 { return nil }
            got += n
        }
        return Data(buf)
    }

    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let n = write(fd, raw.baseAddress! + sent, raw.count - sent)
                if n < 0, errno == EINTR { continue }
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }
}
