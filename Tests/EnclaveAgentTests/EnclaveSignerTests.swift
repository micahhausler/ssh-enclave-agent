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

@Test func accessControlFollowsAuth() {
    #expect(SecureEnclaveP384.accessControlFlags(for: .none) == [.privateKeyUsage])
    #expect(SecureEnclaveP384.accessControlFlags(for: .bio) == [.privateKeyUsage, .biometryAny])
    #expect(SecureEnclaveP384.accessControlFlags(for: .presence) == [.privateKeyUsage, .userPresence])
}

let createRealKeys = ProcessInfo.processInfo.environment["SSH_ENCLAVE_AGENT_TEST_CREATE"] == "1"

@Test(.enabled(if: createRealKeys, "SSH_ENCLAVE_AGENT_TEST_CREATE is not 1"))
func signsWithARealP384Record() throws {
    let scratch = try Scratch()
    let store = KeyStore(directory: scratch.dir.appendingPathComponent("keys"))
    try store.create(createKey(label: "test", type: P384Key.keyType, auth: .none))
    let record = try #require(try store.load(label: "test"))
    #expect(record.type == P384Key.keyType)
    #expect(record.mldsa87 == nil)

    let signer = try resolveSigner(label: "test", store: store, enclave: { throw EnclaveSignerError.notFound($0) }, log: { print($0) })
    let agent = try Agent(signer: signer, comment: "test")
    #expect(agent.keyBlob == record.publicKey)
    let socket = scratch.path("a.sock")
    let running = try Running(Server(agent: agent, path: socket))
    let env = ["SSH_AUTH_SOCK": socket, "HOME": scratch.dir.path, "PATH": "/usr/bin:/bin"]

    let pub = scratch.path("key.pub"), message = scratch.path("message")
    let messageData = Data("signed by a real P-384 record\n".utf8)
    try (agent.authorizedKeysLine + "\n").write(toFile: pub, atomically: true, encoding: .utf8)
    try messageData.write(to: URL(fileURLWithPath: message))
    let sign = try run("/usr/bin/ssh-keygen", ["-Y", "sign", "-f", pub, "-n", "file", message], env: env)
    #expect(sign.status == 0, "\(sign.stderr)")

    let allowed = scratch.path("allowed_signers")
    try "test@example \(agent.authorizedKeysLine)\n".write(toFile: allowed, atomically: true, encoding: .utf8)
    let verify = try run(
        "/usr/bin/ssh-keygen",
        ["-Y", "verify", "-f", allowed, "-I", "test@example", "-n", "file", "-s", message + ".sig"],
        env: env,
        stdin: messageData
    )
    #expect(verify.status == 0, "\(verify.stderr)")
    #expect(verify.stdout.contains("Good \"file\" signature"))
    #expect(running.stop())
}

@available(macOS 26, *)
@Test(.enabled(if: createRealKeys, "SSH_ENCLAVE_AGENT_TEST_CREATE is not 1"))
func signsWithRealCompositeKeys() throws {
    let scratch = try Scratch()
    let store = KeyStore(directory: scratch.dir.appendingPathComponent("keys"))
    try store.create(createKey(label: "test", type: MLDSA87P384Key.keyType, auth: .none))
    let record = try #require(try store.load(label: "test"))
    #expect(record.auth == .none)

    let signer = try EnclaveCompositeSigner(record: record, log: { print($0) })
    let message = Data("signed by real composite keys".utf8)
    let sig = try signer.sign(message)
    #expect(verifyComposite(signatureBlob: sig, publicKeyBlob: record.publicKey, message: message))
    #expect(!verifyComposite(signatureBlob: sig, publicKeyBlob: record.publicKey, message: Data("other".utf8)))
}
