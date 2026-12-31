# Contributing

ssh-enclave-agent is one Swift binary with a LaunchAgent template and a git signing wrapper.
Bug reports and fixes are welcome.

## Scope

ssh-enclave-agent serves Secure Enclave P-384 and `ssh-mldsa87-p384` keys and their OpenSSH certificates to ssh on one socket.
Less code to trust is the point, so a feature has to earn its lines.
For anything larger than a bug fix, open an issue first so the design is agreed before you write the code.

## Build and test

Building needs macOS 14 or later and Xcode or the Swift toolchain.
The tests use CryptoKit software keys, so they need no Secure Enclave and run in CI on GitHub's macOS runners.
The `ssh-mldsa87-p384` tests need macOS 26 for CryptoKit's ML-DSA-87, and skip on older systems.
Opt-in tests sign with real Secure Enclave keys, and they are skipped unless their variables are set.

```sh
swift build
swift test
```

CI also runs the tests under Thread Sanitizer, with `swift test --sanitize=thread --scratch-path .build/tsan`.

The integration tests serve those software keys on a temporary socket and drive `/usr/bin/ssh-add` and `/usr/bin/ssh-keygen` against it.
Apple's OpenSSH doesn't know `ssh-mldsa87-p384`, so the tests that drive OpenSSH 10.7 take its `bin` directory from `SSH_ENCLAVE_AGENT_OPENSSH_BIN` and skip without it:

```sh
SSH_ENCLAVE_AGENT_OPENSSH_BIN="$(brew --prefix)/bin" swift test --filter 'MLDSA87P384|KeyRecord'
```

A change to the protocol, certificate handling, or key selection needs a manual check with a real Secure Enclave key before it merges:

```sh
swift build -c release
.build/release/ssh-enclave-agent public-key --label LABEL
```

`public-key` never signs, so a change to signing, key records, or `create` also runs the opt-in tests for created keys.
They make a throwaway `--auth none` key of each type in the Secure Enclave, keep its record in a temporary directory, sign, and verify the result:

```sh
SSH_ENCLAVE_AGENT_TEST_CREATE=1 swift test --filter 'signsWithARealP384Record|signsWithRealCompositeKeys'
```

The keys are non-permanent, so the tests leave no keychain item, and deleting the temporary directory discards them.
The P-384 test verifies with `/usr/bin/ssh-keygen` through a temporary agent socket.

A change to the `sc_auth` lookup also runs the opt-in test for `sc_auth` identities:

```sh
sc_auth create-ctk-identity -l github-com-micahhausler-ssh-enclave-test-key -k p-384-ne -t none
SSH_ENCLAVE_AGENT_TEST_LABEL=github-com-micahhausler-ssh-enclave-test-key swift test --filter signsWithARealKey
sc_auth list-ctk-identities
sc_auth delete-ctk-identity -h HASH
```

`HASH` is the public key hash that the listing shows for that label.
The label must name a throwaway key made with `-t none`.
The test asks macOS to fail instead of prompting, but whether a `-t bio` key honors that is unconfirmed.

A change to the wire format or certificates also runs the Linux sshd harness in [`test/linux/`](test/linux/README.md), which logs in to OpenSSH 10.7 through the agent.

A manual `serve` check stops the installed LaunchAgent first, because the agent always listens on `~/.ssh/enclave-agent.sock` and refuses to start while another agent holds it.

## Layout

- `Sources/ssh-enclave-agent/main.swift`: prints what the commands return, and builds the agent for `public-key` and `serve`.
- `Sources/EnclaveAgent/`: the library: wire encoding, the key signer and agent protocols, the P-384 and `ssh-mldsa87-p384` key types, certificate parsing with one entry per supported certificate type, the Secure Enclave signers for created P-384 keys, composite keys, and `sc_auth` identities, the key record store and label resolution, flag parsing and the `create`, `list`, and `delete` commands, and the socket server.
- `Tests/EnclaveAgentTests/`: unit and integration tests, with software signers in `Support.swift` and the draft's known-answer vector in `MLDSA87P384Vectors.swift`.
- `test/linux/`: a Containerfile and scripts that run OpenSSH 10.7's sshd in a `container` VM for manual login checks.
- `contrib/`: the LaunchAgent plist template and the `gpg.ssh.program` wrapper for commit signing.
- `scripts/build.sh`: the reproducible release build; CI runs it in two directories and compares the binaries.
- `scripts/release.sh`: tags and publishes a signed release and opens the Homebrew cask PR; `.claude/skills/release/SKILL.md` covers the whole release.
- `hack/diagrams.py`: redraws the README diagram in `docs/img/`, light and dark; run `python3 hack/diagrams.py`, which needs `rsvg-convert` from `brew install librsvg`.
- `Casks/ssh-enclave-agent.rb`: the Homebrew cask, which installs the latest release's signed binary.

## Conventions

- **Protocol and crypto live in `Sources/EnclaveAgent/`.** `main.swift` runs the commands, builds the agent, and starts the server.
- **No dependencies.** The package uses only Apple's SDKs, and a new dependency needs a written reason in the pull request.
- **Refuse rather than guess.** An unknown request, an unknown key, or an ambiguous label gets a failure or a startup error, not a best effort.
  A certificate line that doesn't parse is skipped, and the agent refuses to sign for a certificate it doesn't offer.
- **Every key is named.** Each key comes from an explicit `--label`, and the agent has no default label.
- **One socket.** The agent listens only on `~/.ssh/enclave-agent.sock`, and one agent serves every key.
- **Comments are short markers.** Explanations go in `docs/` or the pull request.
- **Tests stay out of the keychain and `$HOME`.** Tests never use the Secure Enclave, the real keychain, `~/.ssh`, the real key records, or the running agent, except for the opt-in tests.
  One looks up and signs with the one `sc_auth` key its variable names, and the others make throwaway keys in a temporary directory.
  No test creates or deletes an identity.

## Personal details

Never commit a private key, a real public key or certificate, a hostname, or a home path.
Use placeholders such as `host1.example.com`, `LABEL`, `__BIN__`, `__HOME__`, and `__LABEL__` in docs, examples, and templates.

## Docs

- Put one sentence per line in Markdown, so a diff shows the sentence that changed.
- Open each section with what the thing does.
- A heading is a short noun phrase that names its section.
- The README covers setup and common tasks, and other detail goes in `docs/`.
- A pull request that changes a behavior updates the docs that already describe it. A new feature doesn't need its own README section.

## Pull requests

- Keep each pull request to one change, with its tests.
- Say what changed and why in the description, and link the issue when there is one.
- Make sure `swift test` passes, and say whether you ran the manual check with a real key.
- Contributions are licensed under Apache 2.0, the project's license.

## Bug and vulnerability reports

For a bug, open an issue with your ssh-enclave-agent commit, macOS version, Mac model, OpenSSH version, the command you ran, and the agent's log.
Redact hostnames and key material first.

For a vulnerability, don't open a public issue.
Report it privately through the repository's Security tab.
