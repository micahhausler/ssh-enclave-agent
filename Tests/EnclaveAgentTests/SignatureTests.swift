import CryptoKit
import Foundation
import Testing

@testable import EnclaveAgent

func der(_ r: [UInt8], _ s: [UInt8]) -> Data {
    let body = [0x02, UInt8(r.count)] + r + [0x02, UInt8(s.count)] + s
    return Data(body.count < 0x80 ? [0x30, UInt8(body.count)] + body : [0x30, 0x81, UInt8(body.count)] + body)
}

@Test func derToSSHSignature() throws {
    let r: [UInt8] = [0x00] + [0x80] + Array(repeating: 0x11, count: 47)
    let s: [UInt8] = [0x01]
    let blob = try P384Key.signatureBlob(der: der(r, s))

    var inner = WireWriter()
    inner.string(Data(r))
    inner.string(Data(s))
    var expected = WireWriter()
    expected.string("ecdsa-sha2-nistp384")
    expected.string(inner.data)
    #expect(blob == expected.data)
}

let malformedDER: [[UInt8]] = [
    [],
    [0x30],
    [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    [0x30, 0x06, 0x02, 0x01, 0x01, 0x04, 0x01, 0x01],
    [0x30, 0x03, 0x02, 0x01, 0x01],
    [0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00],
    [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x05, 0x01],
    [0x30, 0x84, 0, 0, 0, 6, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
]

@Test(arguments: malformedDER)
func malformedDERThrows(input: [UInt8]) {
    #expect(throws: WireError.self) { try P384Key.signatureBlob(der: Data(input)) }
}

@Test func publicKeyBlobLayout() throws {
    let point = Data([0x04]) + Data(repeating: 0x22, count: 96)
    let blob = try P384Key.publicKeyBlob(x963: point)
    var r = WireReader(blob)
    #expect(try r.text() == "ecdsa-sha2-nistp384")
    #expect(try r.text() == "nistp384")
    #expect(try r.string() == point)
    #expect(r.isAtEnd)
    #expect(try P384Key.point(inKeyBlob: blob) == point)
}

let badPoints: [(UInt8, Int)] = [(0x04, 0), (0x04, 64), (0x02, 48), (0x03, 96), (0x04, 97)]

@Test(arguments: badPoints)
func badPointsRejected(prefix: UInt8, size: Int) {
    let point = size == 0 ? Data() : Data([prefix] + [UInt8](repeating: 1, count: size))
    #expect(throws: WireError.self) { try P384Key.publicKeyBlob(x963: point) }
}

@Test func pointInKeyBlobRejectsOtherTypes() throws {
    var w = WireWriter()
    w.string("ecdsa-sha2-nistp256")
    w.string("nistp256")
    w.string(Data([0x04]) + Data(repeating: 1, count: 64))
    #expect(throws: WireError.self) { try P384Key.point(inKeyBlob: w.data) }
}

@Test func authorizedKeysLineFormat() throws {
    let signer = SoftwareP384Signer()
    let blob = try P384Key.publicKeyBlob(x963: signer.publicPoint)
    let line = AgentKey.authorizedKeysLine(keyType: P384Key.keyType, blob: blob, comment: "ssh-p384")
    #expect(line == "ecdsa-sha2-nistp384 \(blob.base64EncodedString()) ssh-p384")
}

@Test func softwareSignatureRoundtrips() throws {
    let signer = SoftwareP384Signer()
    let message = Data("hello".utf8)
    for _ in 0..<32 {
        let blob = try P384Key.signatureBlob(der: signer.signDER(message))
        var reply = WireWriter()
        reply.byte(14)
        reply.string(blob)
        let sig = try parseSignature(reply.data)
        #expect(signer.key.publicKey.isValidSignature(sig, for: SHA384.hash(data: message)))
    }
}
