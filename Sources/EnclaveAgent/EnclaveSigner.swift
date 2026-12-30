import Foundation
import LocalAuthentication
import Security

public enum EnclaveSignerError: Error, CustomStringConvertible {
    case notFound(String)
    case notP384(String, Int)
    case ambiguous(String, Int)
    case security(String)

    public var description: String {
        switch self {
        case let .notFound(label):
            return "no Secure Enclave key labeled \"\(label)\"; create one with: ssh-enclave-agent create --label \(shellQuoted(label)) --type ecdsa-sha2-nistp384 --auth none"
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
public final class EnclaveSigner: P384Signer {
    private let handle: KeyHandle<SecKey>
    public let publicPoint: Data

    public convenience init(label: String, log: @escaping @Sendable (String) -> Void = { _ in }) throws {
        try self.init(label: label, context: nil, log: log)
    }

    init(label: String, context: LAContext?, log: @escaping @Sendable (String) -> Void) throws {
        let key = try Self.lookup(label: label, context: context)
        var err: Unmanaged<CFError>?
        guard let pub = SecKeyCopyPublicKey(key),
              let point = SecKeyCopyExternalRepresentation(pub, &err) as Data? else {
            throw EnclaveSignerError.security("could not read public key: \(String(describing: err?.takeRetainedValue()))")
        }
        publicPoint = point
        handle = KeyHandle(
            key,
            lookup: { try Self.lookupAgain(label: label, context: context, expecting: point) },
            sign: { SecKeyCreateSignature($0, .ecdsaSignatureMessageX962SHA384, $1 as CFData, &$2) as Data? },
            log: { log("\(label): \($0)") }
        )
    }

    private static func lookup(label: String, context: LAContext?) throws -> SecKey {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrAccessGroup as String: "com.apple.token",
            kSecReturnRef as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        if let context { query[kSecUseAuthenticationContext as String] = context }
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

    private static func lookupAgain(label: String, context: LAContext?, expecting point: Data) throws -> SecKey {
        let fresh: SecKey
        do {
            fresh = try lookup(label: label, context: context)
        } catch EnclaveSignerError.notFound {
            throw EnclaveSignerError.security("the key that was there at startup is no longer found")
        }
        guard let pub = SecKeyCopyPublicKey(fresh),
              SecKeyCopyExternalRepresentation(pub, nil) as Data? == point else {
            throw EnclaveSignerError.security("the key changed since the agent started; restart the agent to use the new one")
        }
        return fresh
    }

    /// ctkd relaunches the token extension when idle, which can leave a held key reference unusable.
    public func signDER(_ data: Data) throws -> Data {
        try handle.signature(over: data)
    }
}

/// `s` as one shell word.
func shellQuoted(_ s: String) -> String {
    let plain = !s.isEmpty && s.utf8.allSatisfy { c in
        (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || "-_./:@%+=,".utf8.contains(c)
    }
    return plain ? s : "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}
