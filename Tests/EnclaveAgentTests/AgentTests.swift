import CryptoKit
import Foundation
import Testing

@testable import EnclaveAgent

func makeAgent(
    _ signer: SoftwareP384Signer = SoftwareP384Signer(),
    certificates: @escaping @Sendable () -> [SSHCertificate] = { [] },
    log: @escaping @Sendable (String) -> Void = { _ in }
) throws -> Agent {
    try Agent(signer: signer, comment: "test-key", certificates: certificates, now: { fixedNow }, log: log)
}

@Test func listsTheKey() throws {
    let signer = SoftwareP384Signer()
    let agent = try makeAgent(signer)
    let ids = try parseIdentities(agent.handle(Data([11])))
    #expect(ids.count == 1)
    #expect(ids[0].0 == (try P384Key.publicKeyBlob(x963: signer.publicPoint)))
    #expect(ids[0].1 == "test-key")
}

@Test func signsWithTheKey() throws {
    let signer = SoftwareP384Signer()
    let agent = try makeAgent(signer)
    let message = Data("session data".utf8)
    let reply = agent.handle(signRequest(blob: agent.keyBlob, data: message))
    let sig = try parseSignature(reply)
    #expect(signer.key.publicKey.isValidSignature(sig, for: SHA384.hash(data: message)))
}

@Test func ignoresSignFlags() throws {
    let signer = SoftwareP384Signer()
    let agent = try makeAgent(signer)
    let message = Data("x".utf8)
    let sig = try parseSignature(agent.handle(signRequest(blob: agent.keyBlob, data: message, flags: 4)))
    #expect(signer.key.publicKey.isValidSignature(sig, for: SHA384.hash(data: message)))
}

@Test func refusesUnknownKey() throws {
    let agent = try makeAgent()
    let other = try P384Key.publicKeyBlob(x963: SoftwareP384Signer().publicPoint)
    #expect(agent.handle(signRequest(blob: other, data: Data("x".utf8))) == Data([5]))
}

let unsupportedTypes: [UInt8] = [0, 1, 9, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 28, 200, 255]

@Test(arguments: unsupportedTypes)
func unsupportedMessagesFail(type: UInt8) throws {
    let agent = try makeAgent()
    #expect(agent.handle(Data([type]) + Data(repeating: 0, count: 8)) == Data([5]))
}

@Test func lockFails() throws {
    let agent = try makeAgent()
    let lock = request {
        $0.byte(22)
        $0.string("passphrase")
    }
    #expect(agent.handle(lock) == Data([5]))
}

@Test func extensionsFailAndLogNothing() throws {
    let logs = LogLines()
    let agent = try makeAgent(log: logs.append)
    let bind = request {
        $0.byte(27)
        $0.string("session-bind@openssh.com")
        $0.string(Data(repeating: 1, count: 40))
    }
    #expect(agent.handle(bind) == Data([5]))
    let query = request {
        $0.byte(27)
        $0.string("query\nsigned 32 bytes with test-key")
    }
    #expect(agent.handle(query) == Data([5]))
    #expect(logs.lines.isEmpty)
}

@Test func truncatedRequestsFail() throws {
    let agent = try makeAgent()
    #expect(agent.handle(Data()) == Data([5]))
    #expect(agent.handle(Data([13])) == Data([5]))
    #expect(agent.handle(Data([13, 0, 0, 0, 9, 1])) == Data([5]))
    #expect(agent.handle(signRequest(blob: agent.keyBlob, data: Data()).dropLast(2)) == Data([5]))
    #expect(agent.handle(Data([27, 0, 0])) == Data([5]))
}

@Test func rejectsNonP384Signer() {
    struct BadSigner: P384Signer {
        var publicPoint: Data { Data([0x04]) + Data(repeating: 1, count: 64) }
        func signDER(_ data: Data) throws -> Data { Data() }
    }
    #expect(throws: WireError.self) { try Agent(signer: BadSigner(), comment: "bad") }
}

@Test func failedSignatureFailsAndLogsWhy() throws {
    struct FailingSigner: P384Signer {
        let publicPoint = SoftwareP384Signer().publicPoint
        func signDER(_ data: Data) throws -> Data { throw EnclaveSignerError.security("token is gone") }
    }
    let logs = LogLines()
    let agent = try Agent(signer: FailingSigner(), comment: "test-key", log: logs.append)
    #expect(agent.handle(signRequest(blob: agent.keyBlob, data: Data("x".utf8))) == Data([5]))
    #expect(logs.lines == ["signing with test-key failed: token is gone"])
}
