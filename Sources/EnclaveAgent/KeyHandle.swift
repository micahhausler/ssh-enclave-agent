import CryptoTokenKit
import Foundation
import LocalAuthentication

/// A key reference that is looked up again when a signature with it fails.
final class KeyHandle<Key>: @unchecked Sendable {
    /// Same contract as `SecKeyCreateSignature`, which can fail without setting the error.
    typealias Sign = (Key, Data, inout Unmanaged<CFError>?) -> Data?

    private let lock = NSLock()
    private var key: Key
    private let lookup: () throws -> Key
    private let sign: Sign
    private let slowAfter: TimeInterval
    private let log: @Sendable (String) -> Void

    init(
        _ key: Key,
        lookup: @escaping () throws -> Key,
        sign: @escaping Sign,
        slowAfter: TimeInterval = 5,
        log: @escaping @Sendable (String) -> Void
    ) {
        self.key = key
        self.lookup = lookup
        self.sign = sign
        self.slowAfter = slowAfter
        self.log = log
    }

    func signature(over data: Data) throws -> Data {
        try warnIfSlow(after: slowAfter, log: log) { try signatureOrRetry(over: data) }
    }

    private func signatureOrRetry(over data: Data) throws -> Data {
        let current = lock.withLock { key }
        do {
            return try signature(with: current, over: data)
        } catch where !isCancel(error) {
            log("signing failed, looking the key up again: \(error)")
        }
        let fresh = try lookup()
        lock.withLock { key = fresh }
        return try signature(with: fresh, over: data)
    }

    private func signature(with key: Key, over data: Data) throws -> Data {
        var err: Unmanaged<CFError>?
        if let sig = sign(key, data, &err) { return sig }
        if let err { throw err.takeRetainedValue() }
        throw EnclaveSignerError.security("the system returned no signature and no error")
    }
}

/// Logs once when `body` is still running after `slowAfter` seconds.
func warnIfSlow<T>(after slowAfter: TimeInterval = 5, log: @escaping @Sendable (String) -> Void, _ body: () throws -> T) rethrows -> T {
    let slow = DispatchWorkItem {
        log("still waiting for a signature after \(String(format: "%g", slowAfter)) seconds")
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + slowAfter, execute: slow)
    defer { slow.cancel() }
    return try body()
}

/// The prompt was dismissed; a retry would prompt again.
func isCancel(_ error: any Error) -> Bool {
    sequence(first: error as NSError) { $0.userInfo[NSUnderlyingErrorKey] as? NSError }.contains { e in
        switch e.domain {
        case LAErrorDomain:
            return [LAError.userCancel, .systemCancel, .appCancel].contains { $0.rawValue == e.code }
        case TKErrorDomain:
            return e.code == TKError.Code.canceledByUser.rawValue
        case NSOSStatusErrorDomain:
            return e.code == Int(errSecUserCanceled)
        default:
            return false
        }
    }
}
