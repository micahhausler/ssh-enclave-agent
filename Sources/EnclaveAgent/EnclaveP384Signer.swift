import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Non-permanent Secure Enclave P-384 keys, kept by their token object ID.
enum SecureEnclaveP384 {
    static let tokenObjectID = "toid" // kSecAttrTokenOID

    static func accessControlFlags(for auth: KeyAuth) -> SecAccessControlCreateFlags {
        switch auth {
        case .none: return [.privateKeyUsage]
        case .bio: return [.privateKeyUsage, .biometryAny]
        case .presence: return [.privateKeyUsage, .userPresence]
        }
    }

    static func accessControl(for auth: KeyAuth) throws -> SecAccessControl {
        guard SecureEnclave.isAvailable else { throw EnclaveSignerError.security("this Mac has no Secure Enclave") }
        var err: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, accessControlFlags(for: auth), &err
        ) else {
            throw EnclaveSignerError.security("can't make the access control: \(describe(err))")
        }
        return acl
    }

    /// A new key and its token object ID.
    static func create(accessControl acl: SecAccessControl) throws -> (key: SecKey, objectID: Data) {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
                kSecAttrAccessControl as String: acl,
            ] as [String: Any],
        ]
        var err: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            throw EnclaveSignerError.security("can't make the P-384 key: \(describe(err))")
        }
        guard let objectID = (SecKeyCopyAttributes(key) as? [String: Any])?[tokenObjectID] as? Data else {
            throw EnclaveSignerError.security("the P-384 key has no token object ID")
        }
        return (key, objectID)
    }

    /// Without the token object ID attribute, `SecKeyCreateWithData` makes a new key, so callers check the public point.
    static func restore(_ objectID: Data, context: LAContext?) throws -> SecKey {
        var attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            tokenObjectID: objectID,
        ]
        if let context { attrs[kSecUseAuthenticationContext as String] = context }
        var err: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(Data() as CFData, attrs as CFDictionary, &err) else {
            throw EnclaveSignerError.security(describe(err))
        }
        return key
    }

    static func publicPoint(of key: SecKey) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let pub = SecKeyCopyPublicKey(key), let point = SecKeyCopyExternalRepresentation(pub, &err) as Data? else {
            throw EnclaveSignerError.security("can't read the P-384 public key: \(describe(err))")
        }
        return point
    }

    /// DER ECDSA over SHA-384 of `data`.
    static func signDER(_ key: SecKey, _ data: Data) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA384, data as CFData, &err) as Data? else {
            if let err { throw err.takeRetainedValue() }
            throw EnclaveSignerError.security("the system returned no signature and no error")
        }
        return der
    }

    /// Runs one signature request with a fresh context whose prompt names the label.
    static func signatureRequest<T>(label: String, log: @escaping @Sendable (String) -> Void, _ body: (LAContext) throws -> T) throws -> T {
        try warnIfSlow(log: { log("\(label): \($0)") }) {
            let context = LAContext()
            context.localizedReason = "sign with \(label)"
            defer { context.invalidate() }
            do {
                return try body(context)
            } catch where isCancel(error) {
                throw EnclaveSignerError.security("cancelled")
            }
        }
    }

    static func describe(_ err: Unmanaged<CFError>?) -> String {
        err.map { "\($0.takeRetainedValue())" } ?? "no error"
    }

    static func cantRestore(_ label: String) -> EnclaveSignerError {
        .security("key \(label) can't be restored on this Mac's Secure Enclave")
    }

    static func noLongerMatches(_ label: String) -> EnclaveSignerError {
        .security("key \(label) no longer matches its record")
    }
}

/// An `ecdsa-sha2-nistp384` key that `create` made, restored from its record for each request.
public final class EnclaveP384Signer: P384Signer {
    public let record: KeyRecord
    public let publicPoint: Data
    private let log: @Sendable (String) -> Void

    /// Makes the key and returns its record.
    public static func create(label: String, auth: KeyAuth, now: Date = Date()) throws -> KeyRecord {
        try KeyStore.validate(label: label)
        let (key, objectID) = try SecureEnclaveP384.create(accessControl: SecureEnclaveP384.accessControl(for: auth))
        let record = KeyRecord(
            type: P384Key.keyType,
            label: label,
            auth: auth,
            created: now,
            publicKey: try P384Key.publicKeyBlob(x963: SecureEnclaveP384.publicPoint(of: key)),
            p384: objectID
        )
        _ = try EnclaveP384Signer(record: record)
        return record
    }

    /// Restores the key without prompting and checks it against the record.
    public init(record: KeyRecord, log: @escaping @Sendable (String) -> Void = { _ in }) throws {
        guard record.type == P384Key.keyType, let point = try? P384Key.point(inKeyBlob: record.publicKey) else {
            throw SecureEnclaveP384.noLongerMatches(record.label)
        }
        self.record = record
        publicPoint = point
        self.log = log
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        _ = try restore(context: context)
    }

    public func signDER(_ data: Data) throws -> Data {
        try SecureEnclaveP384.signatureRequest(label: record.label, log: log) { context in
            try SecureEnclaveP384.signDER(restore(context: context), data)
        }
    }

    private func restore(context: LAContext) throws -> SecKey {
        let label = record.label
        let key: SecKey, point: Data
        do {
            key = try SecureEnclaveP384.restore(record.p384, context: context)
            point = try SecureEnclaveP384.publicPoint(of: key)
        } catch {
            log("\(label): restoring failed: \(error)")
            throw SecureEnclaveP384.cantRestore(label)
        }
        guard point == publicPoint else { throw SecureEnclaveP384.noLongerMatches(label) }
        return key
    }
}
