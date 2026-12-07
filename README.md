# ssh-enclave-agent

*An ssh-agent that serves one non-exportable P-384 key from the Mac's Secure Enclave.*

`ssh-enclave-agent` answers ssh-agent requests on a Unix socket and signs each one with an `ecdsa-sha2-nistp384` key that the Secure Enclave generated and never releases.
ssh, `ssh-keygen -Y sign`, and git commit signing use it like any other agent.
It also offers an OpenSSH user certificate for the key, and rereads the certificate file on every request.

- **The key can't leave the Mac.** The Secure Enclave holds the private key, and the agent only asks it for signatures.
- **It serves one key.** The agent lists the key and each currently valid certificate for it, and refuses requests to add, remove, or lock keys.
- **Only its owner can reach it.** The socket is mode 0600, and the agent drops connections from any other user.

Apple's `/usr/lib/ssh-keychain.dylib` exposes no P-384 key over PKCS#11, so `ssh-keygen -D` prints "cannot read public key from pkcs11".
Its security-key path makes only `sk-ecdsa-sha2-nistp256` keys, because OpenSSH's security-key format is P-256 only.
A plain `ecdsa-sha2-nistp384` key works with GitHub and any OpenSSH server.

## Setup

Setup needs macOS 14 or later on a Mac with a Secure Enclave (Apple silicon or T2), and Xcode or the Swift toolchain to build.

### The key is an sc_auth identity

```sh
sc_auth create-ctk-identity -l ssh-p384 -k p-384-ne -t none
```

`-k p-384-ne` makes a non-exportable P-384 key in the Secure Enclave, and `-t none` lets it sign without a Touch ID prompt.
`-t bio` instead makes every signature wait for Touch ID, which also works when the agent runs as a LaunchAgent.
`ssh-enclave-agent` finds the key by its label, which is `ssh-p384` unless `--label` names another.

```sh
swift build -c release
install -m 755 .build/release/ssh-enclave-agent ~/bin/
```

The build is ad-hoc signed and needs no entitlements.

```sh
ssh-enclave-agent public-key > ~/.ssh/enclave.pub
```

`~/.ssh/enclave.pub` is the public key for GitHub and for `authorized_keys` on personal hosts.

### A LaunchAgent runs it at login

The plist in `contrib/` is a template with `__HOME__` placeholders, because launchd doesn't expand `~`.

```sh
sed "s|__HOME__|$HOME|g" contrib/com.micahhausler.ssh-enclave-agent.plist > ~/Library/LaunchAgents/com.micahhausler.ssh-enclave-agent.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.micahhausler.ssh-enclave-agent.plist
```

The agent listens on `~/.ssh/enclave-agent.sock`, offers the certificate in `~/.ssh/enclave-cert.pub` while it is valid, and logs to `~/Library/Logs/ssh-enclave-agent.log`.
A newly installed build takes over after a restart:

```sh
launchctl kickstart -k gui/$(id -u)/com.micahhausler.ssh-enclave-agent
```

### ssh picks the agent per host

`SSH_AUTH_SOCK` keeps pointing at the default agent, and a Host block in `~/.ssh/config` names this agent for the hosts that trust the key:

```
Host github.com host1.example.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentityFile ~/.ssh/enclave
  IdentitiesOnly yes
```

The block goes above any `Host *` block that sets `IdentityAgent`, because ssh keeps the first value it reads.
`~/.ssh/enclave` is not a file; ssh reads `~/.ssh/enclave.pub` and `~/.ssh/enclave-cert.pub` from that name and signs through the agent.
Without the `IdentityFile` line, `IdentitiesOnly yes` skips the agent's key and ssh falls back to the default key files.

A certificate from an OpenSSH CA goes in `~/.ssh/enclave-cert.pub`, the file the LaunchAgent passes with `--cert`.
The agent rereads that file on every request, so a CA that reissues short-lived certificates needs no agent restart, and an expired certificate is no longer offered.
A line that doesn't parse as a complete certificate is skipped, so the key and any other certificates stay listed.
Hosts that trust the CA accept the certificate, and hosts with the public key in `authorized_keys` accept the plain key.

## Git can sign commits through a wrapper

git signs by running `gpg.ssh.program`, and `ssh-keygen` finds an agent only through `SSH_AUTH_SOCK`.
`contrib/enclave-ssh-keygen` runs `ssh-keygen` with `SSH_AUTH_SOCK` set to this agent, so the rest of the shell keeps its default agent.

```sh
install -m 755 contrib/enclave-ssh-keygen ~/bin/
git config --global gpg.format ssh
git config --global user.signingkey "$HOME/.ssh/enclave.pub"
git config --global gpg.ssh.program "$HOME/bin/enclave-ssh-keygen"
git config --global commit.gpgsign true
```

GitHub marks the commits verified once `~/.ssh/enclave.pub` is also added there as a signing key.

## The agent answers two requests

`REQUEST_IDENTITIES` returns the key, then each certificate in the `--cert` files that matches the key and is valid now.
`SIGN_REQUEST` returns an `ecdsa-sha2-nistp384` signature for the key or one of those certificates.
Every other request, including the `session-bind@openssh.com` extension, gets `SSH_AGENT_FAILURE`, and ssh carries on without it.
A request over 256 KiB closes the connection.

`swift test` swaps the Secure Enclave for a CryptoKit P-384 key, so it runs on CI runners, which have no Secure Enclave.
The integration tests drive `/usr/bin/ssh-add` and `/usr/bin/ssh-keygen` against a real socket.

Post-quantum keys aren't served yet, because OpenSSH's only post-quantum signature type, `ssh-mldsa44-ed25519@openssh.com`, needs ML-DSA-44 and Ed25519, and the Secure Enclave offers neither.

## License

ssh-enclave-agent is licensed under the [Apache License 2.0](LICENSE).
