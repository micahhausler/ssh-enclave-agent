# Design: keys that the agent creates

ssh-enclave-agent creates its own Secure Enclave keys and keeps each key's Secure Enclave handle in one file per label.
It creates two key types.
`ecdsa-sha2-nistp384` is a P-384 key, and `ssh-mldsa87-p384` signs every request with both an ML-DSA-87 key and a P-384 key.
Every private key lives in the Secure Enclave, and one Touch ID prompt covers both halves of a composite signature.
Labels that name `sc_auth` identities keep working, and one agent serves every kind of key on the same socket.

## UX

### Commands

| Command | What it does |
|---|---|
| `create --label LABEL --type ecdsa-sha2-nistp384\|ssh-mldsa87-p384 --auth bio\|presence\|none` | Makes a new key in the Secure Enclave, saves its handle under LABEL, and prints the public key. |
| `list` | Prints every key the agent has created, one per line. |
| `delete --label LABEL --fingerprint SHA256:...` | Removes the key record, which destroys the key for good. |
| `public-key --label LABEL...` | Prints the public key for each label. |
| `serve --label LABEL... [--cert PATH]...` | Serves every labeled key on `~/.ssh/enclave-agent.sock`. |

`--type` and `--auth` are required, so every key states its type and what its signatures wait for.
`bio` makes each signature wait for Touch ID.
`presence` makes each signature wait for Touch ID, or for the login password when Touch ID isn't available.
`none` lets the key sign without a prompt.

A label names either a key record or an `sc_auth` identity, never both.
`create` refuses a label that already names either one, and `serve` and `public-key` refuse to start when a label names both.
Record labels have at most 64 letters, digits, `.`, `_`, and `-`, and don't start with `.`, so each label is a safe file name.

### Example sessions

Creating a key prints the line for `authorized_keys`, so a redirect saves it:

```console
$ ssh-enclave-agent create --label my-github-key --type ecdsa-sha2-nistp384 --auth none > ~/.ssh/my-github-key.pub
ssh-enclave-agent: created ecdsa-sha2-nistp384 key my-github-key (no prompt), SHA256:FINGERPRINT1
$ ssh-enclave-agent create --label my-pqc-key --type ssh-mldsa87-p384 --auth bio > ~/.ssh/my-pqc-key.pub
ssh-enclave-agent: created ssh-mldsa87-p384 key my-pqc-key (Touch ID), SHA256:FINGERPRINT2
```

A composite public key line is about 3,650 characters, because the ML-DSA-87 public key alone is 2,592 bytes.

Listing shows only the keys this agent made, because `sc_auth list-ctk-identities` already lists the others:

```console
$ ssh-enclave-agent list
my-github-key  ecdsa-sha2-nistp384  none      SHA256:FINGERPRINT1  2026-12-29
my-pqc-key     ssh-mldsa87-p384     bio       SHA256:FINGERPRINT2  2026-12-29
```

Serving mixes every kind in one process:

```console
$ ssh-enclave-agent serve --label my-github-key --label my-pqc-key --cert ~/.ssh/my-pqc-key-cert.pub
2026-12-29T17:00:00Z serving my-github-key, my-pqc-key on /Users/USER/.ssh/enclave-agent.sock
$ SSH_AUTH_SOCK=~/.ssh/enclave-agent.sock ssh-add -l
384 SHA256:FINGERPRINT1 my-github-key (ECDSA)
640 SHA256:FINGERPRINT2 my-pqc-key (MLDSA87-P384)
640 SHA256:FINGERPRINT2 my-pqc-key certificate (MLDSA87-P384-CERT)
```

`ssh-keygen -l` reports 640 bits for the composite type, which is OpenSSH's size for the private key, not a security level.

Deleting asks for the fingerprint as well as the label, because the key can't be recovered:

```console
$ ssh-enclave-agent delete --label my-github-key --fingerprint SHA256:FINGERPRINT1
ssh-enclave-agent: deleted my-github-key (SHA256:FINGERPRINT1); a running agent keeps serving it until it restarts
```

### Prompts follow the key's auth

A `bio` or `presence` key shows one prompt per signature request, and the prompt's reason `sign with LABEL` names the key.
A composite key shows one prompt per request, even though the Secure Enclave makes two signatures.
Each request gets its own prompt, and no touch is reused for a later request.
A cancelled prompt fails that request without prompting again, and the agent logs it as `cancelled`.
The agent logs "still waiting for a signature" after 5 seconds, for every kind of key.

A `bio` key needs a fingerprint sensor that the Mac can use, so a closed laptop with an external keyboard that has no Touch ID can't sign with it.
A `presence` key asks for the login password in that case.
Whether that password dialog appears for an agent that runs as a LaunchAgent is unconfirmed.

### Composite keys need OpenSSH 10.7

Only OpenSSH 10.7 and later know `ssh-mldsa87-p384`, and Apple's `/usr/bin/ssh` is older.
The client's ssh, `ssh-add`, and `ssh-keygen` must be 10.7 or later, and so must the server's sshd and any CA's `ssh-keygen`.
An older client skips the key, so Apple's `ssh-add -l` doesn't list it and Apple's ssh never offers it.
GitHub doesn't accept the type yet, so a `github.com` Host block keeps a P-384 key.

### Errors

Each failure is a startup error or a refused request, never a fallback:

| Situation | Message |
|---|---|
| Composite `create` on macOS older than 26 | `ssh-mldsa87-p384 needs macOS 26 or later for ML-DSA-87 in the Secure Enclave` |
| `serve` with a composite key on macOS older than 26 | `key "my-pqc-key" needs macOS 26 or later for ML-DSA-87 in the Secure Enclave` |
| No Secure Enclave | `this Mac has no Secure Enclave` |
| Label already in use | `label "my-pqc-key" already names a key record` or `... an sc_auth identity` |
| Label names both | `label "my-pqc-key" names both an sc_auth identity and a key record; rename one` |
| Label names nothing | `no Secure Enclave key labeled "x"; create one with: ssh-enclave-agent create --label x --type ecdsa-sha2-nistp384 --auth none` |
| Label has a bad character | `label "x y" can't be used; labels have at most 64 letters, digits, ".", "_", and "-", and don't start with "."` |
| Record not mode 0600 | `refusing key record PATH: mode 0644, expected 0600` |
| Record is a symlink, holds another label, or doesn't parse | `refusing key record PATH: it is a symlink`, `... it holds label "x"`, or `... not a valid record` |
| A `.json` file in the keys directory isn't named for a valid label | `refusing key record PATH: its name is not a valid label` |
| Keys directory is a symlink or belongs to another user | `refusing key directory PATH: not a directory` or `... owned by uid N` |
| Record from another Mac or a reset Secure Enclave | `key my-pqc-key can't be restored on this Mac's Secure Enclave` |
| Restored key differs from the record | `key my-pqc-key no longer matches its record` |
| Wrong fingerprint on delete | `my-github-key has fingerprint SHA256:..., not SHA256:...; nothing deleted` |
| Prompt cancelled for a key record | log line `signing with my-pqc-key failed: cancelled`, request refused |

## High-level design

### Components

- **`KeyRecord` and `KeyStore` (`KeyRecord.swift`).** The record format, and the directory of 0600 files that holds them.
- **`createKey`, `recordSigner`, and `resolveSigner` (`KeyRecord.swift`).** Make a key of a type, turn a record into its signer, and turn a label into a record signer or an `sc_auth` signer.
- **`SecureEnclaveP384` (`EnclaveP384Signer.swift`).** Makes, restores, reads, and signs with non-permanent Secure Enclave P-384 keys, and runs each signature request with its own `LAContext`, for both key types.
- **`EnclaveP384Signer` (`EnclaveP384Signer.swift`).** Serves a P-384 record.
- **`MLDSA87P384Key` and `MLDSA87P384Signer` (`MLDSA87P384.swift`).** Composite key, signature, and M' encoding, the certificate key reader, and a `KeySigner` that produces both halves in one call. They are pure code with no availability gate.
- **`EnclaveCompositeSigner` (`EnclaveCompositeSigner.swift`, macOS 26).** Makes and restores both halves of a composite key, and signs with one `LAContext` per request.
- **`ParsedCommand` and `KeyCommands` (`Commands.swift`).** Flag parsing, and the `create`, `list`, and `delete` commands over a store, with the key maker and the `sc_auth` lookup injected so tests use neither.
- **`main.swift`.** Prints what the commands return, and resolves labels for `public-key` and `serve`.
- **`SoftwareCompositeSigner` (tests).** CryptoKit software keys, so CI needs no Secure Enclave.

`Agent`, `Server`, and the ssh-agent protocol are unchanged.
`SSHCertificate.supportedTypes` has one more entry, for `ssh-mldsa87-p384-cert`.

### Key records are 0600 files

Each created key is one file, `~/Library/Application Support/ssh-enclave-agent/keys/LABEL.json`, mode 0600, in a directory of mode 0700.
`create` sets an existing keys directory back to 0700, and refuses one that is a symlink or belongs to another user.
It writes the record to a temporary file in the same directory with `O_CREAT | O_EXCL`, `fsync`s it, and `link`s it into place, so a crash leaves either no record or a whole one, and two `create` runs for one label can't both win.

```json
{
  "auth" : "bio",
  "created" : "2026-12-29T17:00:00Z",
  "label" : "my-pqc-key",
  "mldsa87" : "<CryptoKit dataRepresentation, base64>",
  "p384" : "<Secure Enclave token object ID, base64>",
  "publicKey" : "AAAAEHNzaC1tbGRzYTg3LXAzODQAAAqF...",
  "type" : "ssh-mldsa87-p384",
  "version" : 1
}
```

An `ecdsa-sha2-nistp384` record has the same fields without `mldsa87`.
Both private fields are blobs that the Secure Enclave encrypted, and only this Mac's Secure Enclave can use them.
`publicKey` lets `list` work without the Secure Enclave, and lets `public-key` and `serve` check that what they restored is the key on record.

Loading a record refuses a symlink, a file that isn't regular, a file owned by another user, any mode but 0600, an unknown version or type, a label that doesn't match the file name, and fields that don't fit the type.
The last check needs `mldsa87` exactly when the type is composite, and a public key blob of the record's type.
`list` fails on the first unreadable record instead of skipping it, including a `.json` file whose name isn't a valid label.
`delete` loads the record and compares its fingerprint before it unlinks anything.

An `sc_auth` label may use characters that a record label can't, so label resolution checks the store only for labels that could name a record.

### P-384 keys are non-permanent and kept by token object ID

CryptoKit's `SecureEnclave` has no P-384 type, so `SecKeyCreateRandomKey` makes a non-permanent key with `kSecAttrTokenIDSecureEnclave` and 384 bits.
Its token object ID (`kSecAttrTokenOID`, read from `SecKeyCopyAttributes`) is the blob that the record saves.
`SecKeyCreateWithData` with `kSecAttrTokenID` and `kSecAttrTokenOID` restores it.
The same code makes a P-384 key and the P-384 half of a composite key.

`kSecAttrTokenOID` is exported by Security.framework but missing from its public headers, so the code names its value, `"toid"`, in one place.
Relying on it is an accepted trade-off, because Apple's own `sc_auth` and CryptoKit depend on the same mechanism.
`sc_auth`'s token extension rebuilds its P-384 keys with `SecKeyCreateWithData`, `kSecAttrTokenIDSecureEnclave`, and `kSecAttrTokenOID`, and CryptoKit's `SecureEnclave.P256` accepts a `SecKey` token object ID as its `dataRepresentation`.
`SecKeyCreateWithData` without that attribute silently makes a new key, so every restore compares the public key with the record and refuses on a mismatch.

Every key gets the access control `.privateKeyUsage`, plus `.biometryAny` for `--auth bio` or `.userPresence` for `--auth presence`, with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
For `bio` and `none` these are `sc_auth`'s flags, so a created key signs in the same situations as an `sc_auth` key, including while the screen is locked.

`create` restores the record once before it returns, so a key that can't be restored never reaches the store.
`public-key` and `serve` restore every key at startup with a context that has `interactionNotAllowed` set, so startup never prompts.

### Every request gets its own LAContext

Each signature request with a key record follows these steps:

1. The signer makes a fresh `LAContext` whose `localizedReason` is `sign with LABEL`.
2. It restores the key from its record with that context and checks the public key against the record again.
3. It signs, which shows the one prompt for `bio` and `presence`.
4. It invalidates the context.

An `LAContext` stays authenticated after its first use, so a context per request means no touch carries over to a later request.
Restoring per request also means the signer holds no key reference that ctkd's restarts could leave stale, so it never retries a failed signature.
A cancelled prompt becomes the error `cancelled`.
`EnclaveP384Signer` is a `P384Signer`, so it shares the `ecdsa-sha2-nistp384` encoding with `sc_auth` keys, which keep their own lookup and retry.

### Composite keys sign both halves under one prompt

ML-DSA-87 comes from public CryptoKit API on macOS 26.
`SecureEnclave.MLDSA87.PrivateKey(accessControl:)` makes it, and `init(dataRepresentation:authenticationContext:)` restores it.
Both halves get the same access control.

```swift
public protocol MLDSA87P384Signer: KeySigner {
    var mldsaPublicKey: Data { get }   // 2592 bytes
    var publicPoint: Data { get }      // 97-byte X9.63 point
    func signHalves(_ mPrime: Data) throws -> (mldsa: Data, ecdsaDER: Data)
}
```

The protocol extension builds M', calls `signHalves`, and encodes the signature blob, so the Secure Enclave and software signers share every byte of encoding.

`EnclaveCompositeSigner.signHalves` restores both keys with the request's context and signs the ML-DSA half first, which shows the one prompt.
It then sets `interactionNotAllowed` and signs the P-384 half, which reuses the same authentication.
Setting `interactionNotAllowed` before the second half means a second prompt can never appear, and the request fails instead.

### Composite wire format

The format comes from [OpenSSH's `ssh-mldsa-ecdsa.c`](https://github.com/openssh/openssh-portable/blob/master/ssh-mldsa-ecdsa.c) and [draft-ietf-sshm-composite-sigs-04](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/04/).

```
public key blob:  string "ssh-mldsa87-p384"
                  string ( byte[2592] mldsa_pk || string Q )          Q = 97-byte uncompressed P-384 point
signature blob:   string "ssh-mldsa87-p384"
                  string ( byte[4627] mldsa_sig || mpint r || mpint s )
M'             =  "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA87-ECDSA-P384-SHA512" || 0x00 || SHA-512(M)
mldsa_sig      =  ML-DSA-87.Sign(sk, M', context = "COMPSIG-MLDSA87-ECDSA-P384-SHA512")
(r, s)         =  ECDSA-P384.Sign(sk, M') with SHA-384
certificate:      string "ssh-mldsa87-p384-cert", string nonce, string ( mldsa_pk || string Q ), uint64 serial, ...
```

The 0x00 in M' is the length of the composite context, which SSH always leaves empty.
The ML-DSA context, a separate parameter, is the label.
The P-384 point has no curve-name string, unlike `ecdsa-sha2-nistp384`.
The certificate type has no `@openssh.com` suffix, and its key field is the same single string as in the public key blob.
OpenSSH cites draft -01, and the changes up to -04 don't touch the key, signature, M', or certificate encodings.

### Only ML-DSA needs macOS 26

The package keeps `platforms: [.macOS(.v14)]`.
P-384 records, the encoding, the record store, label resolution, and the certificate reader work on every supported macOS.
`EnclaveCompositeSigner` and `SoftwareCompositeSigner` are `@available(macOS 26, *)`.
A composite `create` fails with the macOS 26 message on older systems, and so do `public-key` and `serve` for a label that names a composite record.

### Threat model

- **The Secure Enclave access control is the guard.** Any process running as the user can read a record and sign with a `none` key, which is the same exposure as an `sc_auth -t none` key, since any process can use the `com.apple.token` items. A `bio` key needs a touch for every signature, and a `presence` key needs a touch or the login password.
- **A touch covers one request.** An `LAContext` stays authenticated after its first use, so each record signer makes a new one per request and invalidates it when done.
- **Records are useless elsewhere.** A copied record or a Time Machine backup can't sign on another Mac or after the Secure Enclave is reset.
- **Deletion is final.** Removing the record discards the only handle, and the Secure Enclave keeps nothing to delete. A running agent keeps its copy in memory until it restarts.
- **The ECDSA nonce is random.** Draft -04 says the composite's P-384 nonce MUST follow RFC 6979, which allows extra random input. The Secure Enclave picks its own nonce, and verifiers can't tell the difference.
- **An undocumented attribute could change.** If Apple changed `kSecAttrTokenOID`, restoring would fail or produce a different key, and the public key check turns either case into a startup error rather than a wrong signature.
- **Forwarding is unchanged.** Forwarding the agent shares created keys like any other key, and a `bio` or `presence` key makes each use visible.

### Testing

- **Encoding.** Known-answer tests use the `ssh-mldsa87-p384` example in draft -04 Appendix A. A key built from its 80-byte seed with CryptoKit reproduces the draft's 2,717-byte public key blob, and the draft's 4,755-byte signature verifies and re-encodes byte for byte.
- **Software signer.** `SoftwareCompositeSigner` runs through `Agent.handle`, certificate parsing, and the socket server, like `SoftwareP384Signer`. These tests run on macOS 26 and skip on older systems.
- **OpenSSH 10.7.** Integration tests drive `ssh-add -L`, `ssh-keygen -Y sign`, `ssh-keygen -Y verify`, `ssh-keygen -s`, and `ssh-keygen -l` from the 10.7 `bin` directory that `SSH_ENCLAVE_AGENT_OPENSSH_BIN` names, and skip when it is unset.
- **Record store.** Tests in a temporary directory cover create, load, list, delete, the modes, label rules, a refused overwrite, records of both types, and each kind of unreadable record.
- **Label resolution.** Tests cover a record only, an identity only, both, neither, and a failed identity lookup beside a record.
- **Commands.** Tests cover flag parsing, including a flag where a value belongs, and the `create`, `list`, and `delete` commands with a temporary store, placeholder keys, and a fake `sc_auth` lookup, so they never prompt.
- **Real Secure Enclave.** Opt-in tests under `SSH_ENCLAVE_AGENT_TEST_CREATE=1` make a throwaway `none` key of each type, keep its record in a temporary directory, sign, and verify, the P-384 one with `/usr/bin/ssh-keygen`. They create no keychain item, because the keys are non-permanent.
- **Linux sshd.** [`test/linux/`](../test/linux/README.md) runs sshd from Wolfi's signed OpenSSH 10.7p2 packages in a `container` VM, published only on localhost. `agent-login.sh` logs in through an agent with a plain key and with a CA-signed certificate, and `smoke.sh` checks the harness with software keys, including `ssh-keygen -Y verify`.

## Future work

### Records move to the data protection keychain

The data protection keychain is the long-term home for key records, with a 0600 file in the meantime.
It needs the agent signed with a Developer ID and a `keychain-access-groups` entitlement, and possibly a provisioning profile, which an ad-hoc build doesn't have.
The record format stays the same, so the move is a new `KeyStore` backend plus a one-time import of existing files.
