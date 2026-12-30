import Foundation
import Testing

@testable import EnclaveAgent

@Test func integersRoundtrip() throws {
    var w = WireWriter()
    w.byte(0xab)
    w.uint32(0x0102_0304)
    w.uint64(0x0102_0304_0506_0708)
    w.uint64(.max)
    let expected: [UInt8] = [0xab, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8] + [UInt8](repeating: 0xff, count: 8)
    #expect(w.data == Data(expected))

    var r = WireReader(w.data)
    #expect(try r.byte() == 0xab)
    #expect(try r.uint32() == 0x0102_0304)
    #expect(try r.uint64() == 0x0102_0304_0506_0708)
    #expect(try r.uint64() == .max)
    #expect(r.isAtEnd)
}

@Test func stringsRoundtrip() throws {
    var w = WireWriter()
    w.string("ssh")
    w.string(Data())
    w.string(Data([0, 1, 2]))
    #expect(w.data == Data([0, 0, 0, 3, 0x73, 0x73, 0x68, 0, 0, 0, 0, 0, 0, 0, 3, 0, 1, 2]))

    var r = WireReader(w.data)
    #expect(try r.text() == "ssh")
    #expect(try r.string() == Data())
    #expect(try r.string() == Data([0, 1, 2]))
    #expect(r.isAtEnd)
}

@Test func rawAppendsWithoutALength() {
    var w = WireWriter()
    w.raw(Data([1, 2]))
    w.raw(Data([9, 9, 3]).dropFirst(2))
    w.string(Data([4]))
    #expect(w.data == Data([1, 2, 3, 0, 0, 0, 1, 4]))
}

@Test func readerOnSliceStartsAtSliceStart() throws {
    let whole = Data([9, 9, 0, 0, 0, 1, 7])
    var r = WireReader(whole.dropFirst(2))
    #expect(try r.string() == Data([7]))
}

@Test func truncationThrows() {
    #expect(throws: WireError.truncated) { var r = WireReader(Data()); _ = try r.byte() }
    #expect(throws: WireError.truncated) { var r = WireReader(Data([0, 0, 1])); _ = try r.uint32() }
    #expect(throws: WireError.truncated) { var r = WireReader(Data([0, 0, 0, 0, 0, 0, 1])); _ = try r.uint64() }
    #expect(throws: WireError.truncated) { var r = WireReader(Data([0, 0, 0, 4, 1, 2])); _ = try r.string() }
    #expect(throws: WireError.truncated) { var r = WireReader(Data([0xff, 0xff, 0xff, 0xff])); _ = try r.string() }
}

@Test func nonUTF8TextThrows() {
    #expect(throws: WireError.self) { var r = WireReader(Data([0, 0, 0, 1, 0xff])); _ = try r.text() }
}

let mpintCases: [([UInt8], [UInt8])] = [
    ([], []),
    ([0], []),
    ([0, 0, 0], []),
    ([0, 0, 5], [5]),
    ([0x7f], [0x7f]),
    ([0x80], [0, 0x80]),
    ([0, 0xff, 1], [0, 0xff, 1]),
    ([0, 0, 0x7f, 0xff], [0x7f, 0xff]),
]

@Test(arguments: mpintCases)
func mpintEncoding(magnitude: [UInt8], body: [UInt8]) {
    var w = WireWriter()
    w.mpint(unsigned: Data(magnitude))
    var expected = WireWriter()
    expected.string(Data(body))
    #expect(w.data == expected.data)
}

@Test func mpintOfSliceWithLeadingZeros() {
    let whole = Data([0xaa, 0, 0, 0x80, 1])
    var w = WireWriter()
    w.mpint(unsigned: whole.dropFirst())
    #expect(w.data == Data([0, 0, 0, 3, 0, 0x80, 1]))
}
