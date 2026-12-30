import Foundation

public enum WireError: Error, Equatable, CustomStringConvertible {
    case truncated
    case malformed(String)

    public var description: String {
        switch self {
        case .truncated: return "message ended early"
        case let .malformed(msg): return "malformed message: \(msg)"
        }
    }
}

/// SSH wire encoding (RFC 4251 section 5).
public struct WireWriter {
    public private(set) var data = Data()

    public init() {}

    public mutating func byte(_ v: UInt8) {
        data.append(v)
    }

    public mutating func uint32(_ v: UInt32) {
        withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) }
    }

    public mutating func uint64(_ v: UInt64) {
        withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) }
    }

    public mutating func string(_ v: Data) {
        uint32(UInt32(v.count))
        data.append(v)
    }

    public mutating func string(_ v: String) {
        string(Data(v.utf8))
    }

    /// Bytes with no length prefix.
    public mutating func raw(_ v: Data) {
        data.append(v)
    }

    /// Unsigned big-endian magnitude as an mpint.
    public mutating func mpint(unsigned v: Data) {
        var bytes = v.drop(while: { $0 == 0 })
        if let first = bytes.first, first & 0x80 != 0 {
            bytes.insert(0, at: bytes.startIndex)
        }
        string(Data(bytes))
    }
}

public struct WireReader {
    private let data: Data
    private var offset: Int

    public init(_ data: Data) {
        self.data = Data(data)
        offset = 0
    }

    public var isAtEnd: Bool { offset == data.count }

    public mutating func byte() throws -> UInt8 {
        guard offset < data.count else { throw WireError.truncated }
        defer { offset += 1 }
        return data[offset]
    }

    public mutating func uint32() throws -> UInt32 {
        let b = try bytes(4)
        return b.reduce(0) { $0 << 8 | UInt32($1) }
    }

    public mutating func uint64() throws -> UInt64 {
        let b = try bytes(8)
        return b.reduce(0) { $0 << 8 | UInt64($1) }
    }

    public mutating func string() throws -> Data {
        try bytes(Int(uint32()))
    }

    public mutating func text() throws -> String {
        guard let s = String(data: try string(), encoding: .utf8) else {
            throw WireError.malformed("string is not UTF-8")
        }
        return s
    }

    private mutating func bytes(_ n: Int) throws -> Data {
        guard n >= 0, data.count - offset >= n else { throw WireError.truncated }
        defer { offset += n }
        return data.subdata(in: offset..<offset + n)
    }
}
