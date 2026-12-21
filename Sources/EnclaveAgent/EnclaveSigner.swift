import Foundation
import Security

public enum EnclaveSignerError: Error, CustomStringConvertible {
    case notFound(String)
    case notP384(String, Int)
    case ambiguous(String, Int)
    case security(String)

    public var description: String {
        switch self {
        case let .notFound(label):
            return "no Secure Enclave key labeled \"\(label)\"; create one with: sc_auth create-ctk-identity -l \(label) -k p-384-ne -t none"
        case let .notP384(label, bits):
            return "key \"\(label)\" is \(bits)-bit, not P-384"
        case let .ambiguous(label, count):
            return "\(count) Secure Enclave keys are labeled \"\(label)\"; pass --label with a unique label"
        case let .security(msg):
            return msg
        }
    }
}

/// A P-384 key held by a CryptoTokenKit token, such as an `sc_auth` Secure Enclave identity.
public final class EnclaveSigner: P384Signer, @unchecked Sendable {
    private let label: String
    private let lock = NSLock()
    private var key: SecKey
    public let publicPoint: Data

    public init(label: String) throws {
        self.label = label
        key = try Self.lookup(label: label)
        var err: Unmanaged<CFError>?
        guard let pub = SecKeyCopyPublicKey(key),
              let point = SecKeyCopyExternalRepresentation(pub, &err) as Data? else {
            throw EnclaveSignerError.security("could not read public key: \(String(describing: err?.takeRetainedValue()))")
        }
        publicPoint = point
    }

    private static func lookup(label: String) throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrAccessGroup as String: "com.apple.token",
            kSecReturnRef as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw EnclaveSignerError.security("keychain lookup failed: \(status)")
        }
        let items = ((out as? [[String: Any]]) ?? []).filter {
            ($0[kSecAttrLabel as String] as? String) == label
                && Self.isPrivate($0[kSecAttrKeyClass as String])
        }
        guard let item = items.first else { throw EnclaveSignerError.notFound(label) }
        guard items.count == 1 else { throw EnclaveSignerError.ambiguous(label, items.count) }
        let bits = (item[kSecAttrKeySizeInBits as String] as? Int) ?? 0
        guard bits == 384 else { throw EnclaveSignerError.notP384(label, bits) }
        guard let ref = item[kSecValueRef as String],
              CFGetTypeID(ref as CFTypeRef) == SecKeyGetTypeID() else {
            throw EnclaveSignerError.security("keychain item \"\(label)\" has no key reference")
        }
        return ref as! SecKey
    }

    /// CFNumber on token items.
    private static func isPrivate(_ keyClass: Any?) -> Bool {
        let value = (keyClass as? String) ?? (keyClass as? NSNumber)?.stringValue
        return value == (kSecAttrKeyClassPrivate as String)
    }

    /// ctkd relaunches the token extension when idle, which can leave a held key reference unusable.
    public func signDER(_ data: Data) throws -> Data {
        let current = lock.withLock { key }
        if let sig = try? Self.sign(current, data) { return sig }
        let fresh = try Self.lookup(label: label)
        guard let pub = SecKeyCopyPublicKey(fresh),
              SecKeyCopyExternalRepresentation(pub, nil) as Data? == publicPoint else {
            throw EnclaveSignerError.security("key \"\(label)\" changed since the agent started")
        }
        lock.withLock { key = fresh }
        return try Self.sign(fresh, data)
    }

    private static func sign(_ key: SecKey, _ data: Data) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA384, data as CFData, &err) as Data? else {
            throw EnclaveSignerError.security("signing failed: \(String(describing: err?.takeRetainedValue()))")
        }
        return sig
    }
}
