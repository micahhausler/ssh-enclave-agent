# ssh-enclave-agent

*An ssh-agent that serves non-exportable keys from the Mac's Secure Enclave.*

`ssh-enclave-agent` answers ssh-agent requests on a Unix socket and signs each one with an `ecdsa-sha2-nistp384` key that the Secure Enclave generated and never releases.
ssh, `ssh-keygen -Y sign`, and git commit signing use it like any other agent.
It also offers OpenSSH user certificates for its keys, and rereads the certificate files on every request.

- **The keys can't leave the Mac.** The Secure Enclave holds each private key, and the agent only asks it for signatures.
- **It serves only its own keys.** The agent lists each key and each currently valid certificate for it, and refuses requests to add, remove, or lock keys.
- **Only its owner can reach it.** The socket is mode 0600, and the agent drops connections from any other user.

Apple's `/usr/lib/ssh-keychain.dylib` exposes no P-384 key over PKCS#11.
Its security-key path makes only `sk-ecdsa-sha2-nistp256` keys, because OpenSSH's security-key format is P-256 only.
A plain `ecdsa-sha2-nistp384` key works with GitHub and any OpenSSH server.

One socket can serve any number of keys and their SSH certificates.
Currently, the agent serves no other key type:

- P-256 keys already work through Apple's `ssh-keychain.dylib`, as `sk-ecdsa-sha2-nistp256` security keys.
- P-521, RSA, and Ed25519 keys can't be non-exportable, because the Secure Enclave doesn't generate them.
- Post-quantum keys need algorithms the Secure Enclave lacks, as [the protocol section](#the-agent-only-lists-keys-and-signs) explains.

## Setup

Setup needs macOS 14 or later on a Mac with a Secure Enclave (Apple silicon or T2), and Xcode or the Swift toolchain to build.

1. **Install into `~/bin`.**

   ```sh
   swift build -c release
   install -m 755 .build/release/ssh-enclave-agent ~/bin/
   ```

   The build is ad-hoc signed and needs no entitlements.

2. **Create a key in the Secure Enclave.**
   `sc_auth create-ctk-identity` makes a CryptoTokenKit identity, a private key and a self-signed certificate that macOS stores under a label.

   ```sh
   sc_auth create-ctk-identity -l ssh-p384 -k p-384-ne -t none
   ```

   `-k p-384-ne` makes a non-exportable P-384 key in the Secure Enclave, and `-t none` lets it sign without a Touch ID prompt.
   `-t bio` instead makes every signature wait for Touch ID, which also works when the agent runs as a LaunchAgent.
   `ssh-enclave-agent` finds the key by that label, so every later command names it with `--label`.

3. **Export the public key.**

   ```sh
   ssh-enclave-agent public-key --label ssh-p384 > ~/.ssh/enclave.pub
   ```

   `~/.ssh/enclave.pub` is the public key for GitHub and for `authorized_keys` on personal hosts.

4. **Run the agent at login.**
   The plist in `contrib/` is a template with `__HOME__` and `__LABEL__` placeholders, because launchd doesn't expand `~`.

   ```sh
   sed -e "s|__HOME__|$HOME|g" -e "s|__LABEL__|ssh-p384|g" contrib/com.micahhausler.ssh-enclave-agent.plist > ~/Library/LaunchAgents/com.micahhausler.ssh-enclave-agent.plist
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.micahhausler.ssh-enclave-agent.plist
   ```

   The agent always listens on `~/.ssh/enclave-agent.sock`, refuses to start while another agent holds it, offers the certificate in `~/.ssh/enclave-cert.pub` while it is valid, and logs to `~/Library/Logs/ssh-enclave-agent.log`.
   A newly installed build takes over after a restart:

   ```sh
   launchctl kickstart -k gui/$(id -u)/com.micahhausler.ssh-enclave-agent
   ```

   An identity deleted and recreated under the same label holds a new key.
   The agent refuses to sign with it until a restart, and step 3 exports its new public key.

5. **Point ssh at the agent.**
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

## Configuration

The agent's flags and the ssh config cover certificates, several keys, and commit signing.

### Compatible with SSH certificates

A certificate from an OpenSSH CA goes in `~/.ssh/enclave-cert.pub`, the file the LaunchAgent passes with `--cert`.
The agent rereads that file on every request, so a CA that reissues short-lived certificates needs no agent restart, and an expired certificate is no longer offered.
A line that doesn't parse as a complete certificate is skipped, so the key and any other certificates stay listed.
Hosts that trust the CA accept the certificate, and hosts with the public key in `authorized_keys` accept the plain key.

### One socket serves multiple keys

Each `--label` loads one Secure Enclave key, so a GitHub key and a key for other hosts can share one agent.
Each key needs its own identity and public key file:

```sh
sc_auth create-ctk-identity -l github -k p-384-ne -t none
sc_auth create-ctk-identity -l hosts -k p-384-ne -t none
ssh-enclave-agent public-key --label github > ~/.ssh/github.pub
ssh-enclave-agent public-key --label hosts > ~/.ssh/hosts.pub
```

The LaunchAgent's `ProgramArguments` gets one `--label` pair per key:

```xml
        <string>serve</string>
        <string>--label</string>
        <string>github</string>
        <string>--label</string>
        <string>hosts</string>
        <string>--cert</string>
        <string>__HOME__/.ssh/hosts-cert.pub</string>
```

The agent refuses to start when a label repeats, two labels name the same key, or a label names no identity.
launchd rereads the plist only at bootstrap, so a changed plist needs `launchctl bootout gui/$(id -u)/com.micahhausler.ssh-enclave-agent` before the `bootstrap` command above.

The Host blocks share `IdentityAgent` and differ in `IdentityFile`:

```
Host github.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentityFile ~/.ssh/github
  IdentitiesOnly yes

Host host1.example.com host2.example.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentityFile ~/.ssh/hosts
  IdentitiesOnly yes
```

ssh reads `~/.ssh/hosts.pub` and `~/.ssh/hosts-cert.pub` for the second block, and the agent signs with the key that matches.
A `--cert` file can hold certificates for any of the keys, because the agent matches each certificate to its key by public key.

### Commit signing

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

## The agent only lists keys and signs

`ssh-add -L` and ssh see each key in `--label` order, each followed by its currently valid certificates.
A signature comes from whichever key ssh asks for, directly or through one of its certificates.
The agent refuses everything else, such as `ssh-add` adding a key or `ssh-add -d` removing one, and ssh works without those.

Post-quantum keys aren't served yet, because OpenSSH's only post-quantum signature type, `ssh-mldsa44-ed25519@openssh.com`, needs ML-DSA-44 and Ed25519, and the Secure Enclave offers neither.

## License

ssh-enclave-agent is licensed under the [Apache License 2.0](LICENSE).
[CONTRIBUTING.md](CONTRIBUTING.md) covers building, testing, and sending changes.
