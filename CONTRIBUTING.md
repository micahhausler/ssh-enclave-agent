# Contributing

ssh-enclave-agent is one Swift binary with a LaunchAgent template and a git signing wrapper.
Bug reports and fixes are welcome.

## What belongs in ssh-enclave-agent

ssh-enclave-agent serves Secure Enclave P-384 keys and their OpenSSH certificates to ssh on one socket.
Less code to trust is the point, so a feature has to earn its lines.
For anything larger than a bug fix, open an issue first so the design is agreed before you write the code.

## Build and test

Building needs macOS 14 or later and Xcode or the Swift toolchain.
The tests use CryptoKit software keys, so they need no Secure Enclave and run in CI on GitHub's macOS runners.
One opt-in test signs with a real key, and it is skipped unless `SSH_ENCLAVE_AGENT_TEST_LABEL` is set.

```sh
swift build
swift test
```

CI also runs the tests under Thread Sanitizer, with `swift test --sanitize=thread --scratch-path .build/tsan`.

The integration tests serve those software keys on a temporary socket and drive `/usr/bin/ssh-add` and `/usr/bin/ssh-keygen` against it.
A change to the protocol, certificate handling, or key selection needs a manual check with a real Secure Enclave key before it merges:

```sh
swift build -c release
.build/release/ssh-enclave-agent public-key --label LABEL
```

`public-key` never signs, so a change to signing or key lookup also runs the opt-in test, which signs once and verifies the result:

```sh
sc_auth create-ctk-identity -l github-com-micahhausler-ssh-enclave-test-key -k p-384-ne -t none
SSH_ENCLAVE_AGENT_TEST_LABEL=github-com-micahhausler-ssh-enclave-test-key swift test --filter signsWithARealKey
sc_auth list-ctk-identities
sc_auth delete-ctk-identity -h HASH
```

`HASH` is the public key hash that the listing shows for that label.
The label must name a throwaway key made with `-t none`.
The test asks macOS to fail instead of prompting, but whether a `-t bio` key honors that is unconfirmed.

A manual `serve` check stops the installed LaunchAgent first, because the agent always listens on `~/.ssh/enclave-agent.sock` and refuses to start while another agent holds it.

## Layout

- `Sources/ssh-enclave-agent/main.swift`: flags and the `public-key` and `serve` commands.
- `Sources/EnclaveAgent/`: the library: wire encoding, the key signer and agent protocols, the P-384 key type, certificate parsing with one entry per supported certificate type, the Secure Enclave signer, and the socket server.
- `Tests/EnclaveAgentTests/`: unit and integration tests, with software signers in `Support.swift`.
- `contrib/`: the LaunchAgent plist template and the `gpg.ssh.program` wrapper for commit signing.

## Conventions

- **Protocol and crypto live in `Sources/EnclaveAgent/`.** `main.swift` reads flags, builds the agent, and starts the server.
- **No dependencies.** The package uses only Apple's SDKs, and a new dependency needs a written reason in the pull request.
- **Refuse rather than guess.** An unknown request, an unknown key, or an ambiguous label gets a failure or a startup error, not a best effort.
  A certificate line that doesn't parse is skipped, and the agent refuses to sign for a certificate it doesn't offer.
- **Every key is named.** Each key comes from an explicit `--label`, and the agent has no default label.
- **One socket.** The agent listens only on `~/.ssh/enclave-agent.sock`, and one agent serves every key.
- **Comments are short markers.** Explanations go in the README or the pull request.
- **Tests stay out of the keychain and `$HOME`.** Tests never use the Secure Enclave, the real keychain, `~/.ssh`, or the running agent, except for the opt-in test, which looks up and signs with the one key its variable names.
  No test creates or deletes an identity.

## Keep personal details out of the repo

Never commit a private key, a real public key or certificate, a hostname, or a home path.
Use placeholders such as `host1.example.com`, `LABEL`, `__HOME__`, and `__LABEL__` in docs, examples, and templates.

## Writing docs

- Put one sentence per line in Markdown, so a diff shows the sentence that changed.
- Open each section with what the thing does, and state the point in each heading.
- The README describes what is built. Change it in the same pull request as the behavior.

## Pull requests

- Keep each pull request to one change, with its tests.
- Say what changed and why in the description, and link the issue when there is one.
- Make sure `swift test` passes, and say whether you ran the manual check with a real key.
- Contributions are licensed under Apache 2.0, the project's license.

## Report a bug or a vulnerability

For a bug, open an issue with your ssh-enclave-agent commit, macOS version, Mac model, OpenSSH version, the command you ran, and the agent's log.
Redact hostnames and key material first.

For a vulnerability, don't open a public issue.
Report it privately through the repository's Security tab.
