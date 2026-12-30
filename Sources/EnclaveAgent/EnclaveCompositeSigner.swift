import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// A composite key whose ML-DSA-87 and P-384 halves both live in the Secure Enclave.
@available(macOS 26, *)
public final class EnclaveCompositeSigner: MLDSA87P384Signer {
    public let record: KeyRecord
    public let mldsaPublicKey: Data
    public let publicPoint: Data
    private let log: @Sendable (String) -> Void

    /// Makes both keys with the same access control and returns their record.
    public static func create(label: String, auth: KeyAuth, now: Date = Date()) throws -> KeyRecord {
        try KeyStore.validate(label: label)
        let acl = try SecureEnclaveP384.accessControl(for: auth)
        let mldsa = try SecureEnclave.MLDSA87.PrivateKey(accessControl: acl)
        let (p384, objectID) = try SecureEnclaveP384.create(accessControl: acl)
        let record = KeyRecord(
            type: MLDSA87P384Key.keyType,
            label: label,
            auth: auth,
            created: now,
            publicKey: try MLDSA87P384Key.publicKeyBlob(mldsa: mldsa.publicKey.rawRepresentation, point: SecureEnclaveP384.publicPoint(of: p384)),
            mldsa87: mldsa.dataRepresentation,
            p384: objectID
        )
        _ = try EnclaveCompositeSigner(record: record)
        return record
    }

    /// Restores both keys without prompting and checks them against the record.
    public init(record: KeyRecord, log: @escaping @Sendable (String) -> Void = { _ in }) throws {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        let keys = try Self.restore(record, context: context, log: log)
        self.record = record
        mldsaPublicKey = keys.mldsa.publicKey.rawRepresentation
        publicPoint = keys.point
        self.log = log
    }

    public func signHalves(_ mPrime: Data) throws -> (mldsa: Data, ecdsaDER: Data) {
        try SecureEnclaveP384.signatureRequest(label: record.label, log: log) { context in
            let keys = try Self.restore(record, context: context, log: log)
            let mldsa = try keys.mldsa.signature(for: mPrime, context: MLDSA87P384Key.label)
            // The P-384 half rides on the same authentication.
            context.interactionNotAllowed = true
            return (mldsa, try SecureEnclaveP384.signDER(keys.p384, mPrime))
        }
    }

    private struct Keys {
        let mldsa: SecureEnclave.MLDSA87.PrivateKey
        let p384: SecKey
        let point: Data
    }

    private static func restore(_ record: KeyRecord, context: LAContext, log: @Sendable (String) -> Void) throws -> Keys {
        let label = record.label
        let keys: Keys
        do {
            guard let blob = record.mldsa87 else { throw EnclaveSignerError.security("the record has no ML-DSA-87 key") }
            let mldsa = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: blob, authenticationContext: context)
            let p384 = try SecureEnclaveP384.restore(record.p384, context: context)
            keys = Keys(mldsa: mldsa, p384: p384, point: try SecureEnclaveP384.publicPoint(of: p384))
        } catch {
            log("\(label): restoring failed: \(error)")
            throw SecureEnclaveP384.cantRestore(label)
        }
        guard (try? MLDSA87P384Key.publicKeyBlob(mldsa: keys.mldsa.publicKey.rawRepresentation, point: keys.point)) == record.publicKey else {
            throw SecureEnclaveP384.noLongerMatches(label)
        }
        return keys
    }
}
