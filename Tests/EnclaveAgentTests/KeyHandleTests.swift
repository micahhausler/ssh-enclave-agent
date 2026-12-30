import CryptoTokenKit
import Foundation
import LocalAuthentication
import Testing

@testable import EnclaveAgent

/// Handles are integers; handle 0 is the one held since startup.
final class FakeToken: @unchecked Sendable {
    enum Failure {
        case error(String, Int)
        case wrapped(String, Int)
        case noError
    }

    var signFailure: [Int: Failure] = [:]
    var lookupFailure: (any Error)?
    var signDelay: TimeInterval = 0
    var signedWith: [Int] = []
    var lookups = 0
    let logs = LogLines()

    func handle(slowAfter: TimeInterval = 60) -> KeyHandle<Int> {
        KeyHandle(0, lookup: { [self] in
            lookups += 1
            if let lookupFailure { throw lookupFailure }
            return lookups
        }, sign: { [self] key, _, err in
            signedWith.append(key)
            Thread.sleep(forTimeInterval: signDelay)
            switch signFailure[key] {
            case let .error(domain, code):
                err = Unmanaged.passRetained(CFErrorCreate(nil, domain as CFString, code, nil))
                return nil
            case let .wrapped(domain, code):
                let info = [NSUnderlyingErrorKey: NSError(domain: domain, code: code)] as CFDictionary
                err = Unmanaged.passRetained(CFErrorCreate(nil, TKErrorDomain as CFString, TKError.Code.corruptedData.rawValue, info))
                return nil
            case .noError:
                return nil
            case nil:
                return Data([UInt8(key)])
            }
        }, slowAfter: slowAfter, log: logs.append)
    }
}

let stale = FakeToken.Failure.error(TKErrorDomain, TKError.Code.objectNotFound.rawValue)

@Test func staleKeyIsReplacedOnceAndKept() throws {
    let token = FakeToken()
    token.signFailure[0] = stale
    let handle = token.handle()
    #expect(try handle.signature(over: Data()) == Data([1]))
    #expect(try handle.signature(over: Data()) == Data([1]))
    #expect(token.signedWith == [0, 1, 1])
    #expect(token.lookups == 1)
    #expect(token.logs.lines.count == 1)
    #expect(token.logs.lines.first?.contains(TKErrorDomain) == true)
}

@Test func failureWithoutAnErrorIsRetriedAndLogged() throws {
    let token = FakeToken()
    token.signFailure[0] = .noError
    #expect(try token.handle().signature(over: Data()) == Data([1]))
    #expect(token.signedWith == [0, 1])
    #expect(token.logs.lines == ["signing failed, looking the key up again: the system returned no signature and no error"])
}

@Test func failedLookupLogsTheSigningErrorAndKeepsTheKey() throws {
    let token = FakeToken()
    token.signFailure[0] = stale
    token.lookupFailure = EnclaveSignerError.security("the key changed")
    let handle = token.handle()
    #expect(throws: EnclaveSignerError.self) { try handle.signature(over: Data()) }
    #expect(token.logs.lines.first?.contains(TKErrorDomain) == true)

    token.signFailure = [:]
    #expect(try handle.signature(over: Data()) == Data([0]))
    #expect(token.lookups == 1)
}

@Test(arguments: [
    (LAErrorDomain, LAError.userCancel.rawValue),
    (LAErrorDomain, LAError.systemCancel.rawValue),
    (LAErrorDomain, LAError.appCancel.rawValue),
    (TKErrorDomain, TKError.Code.canceledByUser.rawValue),
    (NSOSStatusErrorDomain, Int(errSecUserCanceled)),
])
func cancelledSignatureIsNotRetried(domain: String, code: Int) {
    for failure in [FakeToken.Failure.error(domain, code), .wrapped(domain, code)] {
        let token = FakeToken()
        token.signFailure[0] = failure
        #expect(throws: (any Error).self) { try token.handle().signature(over: Data()) }
        #expect(token.signedWith == [0])
        #expect(token.lookups == 0)
    }
}

@Test func otherAuthenticationFailuresAreRetried() throws {
    let code = TKError.Code.authenticationFailed.rawValue
    for failure in [FakeToken.Failure.error(TKErrorDomain, code), .wrapped(TKErrorDomain, code)] {
        let token = FakeToken()
        token.signFailure[0] = failure
        #expect(try token.handle().signature(over: Data()) == Data([1]))
    }
}

@Test func retriesOnlyOnce() {
    let token = FakeToken()
    token.signFailure = [0: stale, 1: stale]
    #expect(throws: (any Error).self) { try token.handle().signature(over: Data()) }
    #expect(token.signedWith == [0, 1])
}

@Test func slowSignatureLogsOnce() throws {
    let token = FakeToken()
    token.signDelay = 1.5
    _ = try token.handle(slowAfter: 1).signature(over: Data())
    #expect(token.logs.lines == ["still waiting for a signature after 1 seconds"])
}

@Test func fastSignatureLogsNothing() throws {
    let token = FakeToken()
    _ = try token.handle(slowAfter: 0.2).signature(over: Data())
    Thread.sleep(forTimeInterval: 0.4)
    #expect(token.logs.lines.isEmpty)
}

@Test func signatureRequestNamesTheLabelAndReportsACancel() {
    let reasons = LogLines()
    var calls = 0
    #expect {
        try SecureEnclaveP384.signatureRequest(label: "pq", log: { _ in }) { context -> Data in
            calls += 1
            reasons.append(context.localizedReason)
            throw NSError(domain: LAErrorDomain, code: LAError.userCancel.rawValue)
        }
    } throws: { "\($0)" == "cancelled" }
    #expect(calls == 1)
    #expect(reasons.lines == ["sign with pq"])
}
