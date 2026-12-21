import CryptoKit
import Foundation
import LocalAuthentication
import Testing

@testable import EnclaveAgent

let realKeyLabel = ProcessInfo.processInfo.environment["SSH_ENCLAVE_AGENT_TEST_LABEL"] ?? ""

@Test(.enabled(if: !realKeyLabel.isEmpty, "SSH_ENCLAVE_AGENT_TEST_LABEL names no key"))
func signsWithARealKey() throws {
    let context = LAContext()
    context.interactionNotAllowed = true
    let signer = try EnclaveSigner(label: realKeyLabel, context: context, log: { print($0) })
    let message = Data("signed by a real key".utf8)
    let signature = try P384.Signing.ECDSASignature(derRepresentation: signer.signDER(message))
    let key = try P384.Signing.PublicKey(x963Representation: signer.publicPoint)
    #expect(key.isValidSignature(signature, for: message))
}
