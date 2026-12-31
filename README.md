# ssh-enclave-agent

*An ssh-agent that serves non-exportable keys from the Mac's Secure Enclave.*

`ssh-enclave-agent` answers ssh-agent requests on a Unix socket and signs each one with a key that the Secure Enclave generated and never releases.
ssh, `ssh-keygen -Y sign`, and git commit signing use it like any other agent.
It also offers OpenSSH user certificates for its keys, and rereads the certificate files on every request.

- **The keys can't leave the Mac.** The Secure Enclave holds each private key, and the agent only asks it for signatures.
- **It serves only its own keys.** The agent lists each key and each currently valid certificate for it, and refuses requests to add, remove, or lock keys.
- **Only its owner can reach it.** The socket is mode 0600, and the agent drops connections from any other user.

One socket serves any number of keys of these types:

- `ecdsa-sha2-nistp384` keys work with GitHub and any OpenSSH server. Apple's `/usr/lib/ssh-keychain.dylib` exposes only `sk-ecdsa-sha2-nistp256` keys and RSA keys over PKCS#11, with no P-384 support.
- [`ssh-mldsa87-p384` keys](#post-quantum-keys) are post-quantum keys that sign with both ML-DSA-87 and P-384, and need macOS 26 or later.

## Setup

Setup needs macOS 14 or later on a Mac with a Secure Enclave.
The Homebrew install needs Apple silicon, and a Mac with a T2 chip builds from a checkout with Xcode 26 or later.

1. **Install with Homebrew**, which installs the latest signed and notarized release.

   ```sh
   brew tap micahhausler/ssh-enclave-agent https://github.com/micahhausler/ssh-enclave-agent
   brew trust micahhausler/ssh-enclave-agent
   brew install --cask ssh-enclave-agent
   ```

   From a checkout, `swift build -c release` and `install -m 755 .build/release/ssh-enclave-agent contrib/enclave-ssh-keygen ~/bin/` install it instead.

2. **Create a key in the Secure Enclave.**

   ```sh
   ssh-enclave-agent create --label my-key --type ecdsa-sha2-nistp384 --auth none > ~/.ssh/my-key.pub
   ```

   The public key goes wherever the key should be trusted, and its file name matches the label for step 4.
   [Key records](#key-records) covers `--auth` and existing `sc_auth` keys.

3. **Run the agent at login.**
   A LaunchAgent keeps the agent running, because ssh signs through it.

   ```sh
   sed -e "s|__BIN__|$(command -v ssh-enclave-agent)|g" -e "s|__HOME__|$HOME|g" -e "s|__LABEL__|my-key|g" "$(brew --prefix)/share/ssh-enclave-agent/dev.hausler.ssh-enclave-agent.plist" > ~/Library/LaunchAgents/dev.hausler.ssh-enclave-agent.plist
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.hausler.ssh-enclave-agent.plist
   ```

   A checkout has the template at `contrib/dev.hausler.ssh-enclave-agent.plist`.
   The agent listens on `~/.ssh/enclave-agent.sock` and logs to `~/Library/Logs/ssh-enclave-agent.log`.

4. **Point ssh at the agent.**
   A Host block in `~/.ssh/config`, above any `Host *` block that sets `IdentityAgent`, names this agent for the hosts that trust the key:

   ```
   Host github.com host1.example.com
     IdentityAgent ~/.ssh/enclave-agent.sock
     IdentityFile ~/.ssh/my-key
     IdentitiesOnly yes
   ```

   ssh reads `~/.ssh/my-key.pub` and `~/.ssh/my-key-cert.pub` from the `IdentityFile` name, and the agent signs.
   Without the `IdentityFile` line, `IdentitiesOnly yes` skips the agent's key.

## Configuration

### Key records

`create` saves each key's Secure Enclave handle in `~/Library/Application Support/ssh-enclave-agent/keys/<key-name>.json`, mode 0600, in a directory that it keeps at mode 0700.
Only this Mac's Secure Enclave can use the handle, so a copied or backed-up record can't sign anywhere else.
`--auth` sets what each signature waits for:

- `none` signs without a prompt.
- `bio` waits for Touch ID.
- `presence` waits for Touch ID, or for the login password when Touch ID isn't available, such as with the lid closed.

An identity from `sc_auth create-ctk-identity` also works with `--label`, without a record.
A label has at most 64 letters, digits, `.`, `_`, and `-`, and doesn't start with `.`.
`create` refuses a label that already names a key, and the agent refuses to start when one label names both a record and an `sc_auth` identity, or when a record isn't mode 0600.

A `bio` or `presence` key shows one prompt per signature request, and the prompt names the label.
No touch carries over to a later request, and a composite key's one prompt covers both of its halves.
A cancelled prompt fails that request, and the agent logs it as `cancelled`.

`list` prints each record's label, type, auth, fingerprint, and creation date.
`delete` destroys a key for good, so it needs the fingerprint that `list` prints:

```sh
ssh-enclave-agent list
ssh-enclave-agent delete --label my-homelab-key --fingerprint SHA256:...
```

A running agent keeps serving a deleted key until it restarts.

### Multiple keys

Each `--label` loads one Secure Enclave key, so a GitHub key and a key for homelab hosts can share one agent.
Each key needs its own label and public key file:

```sh
ssh-enclave-agent create --label my-github-key --type ecdsa-sha2-nistp384 --auth none > ~/.ssh/my-github-key.pub
ssh-enclave-agent create --label my-homelab-key --type ecdsa-sha2-nistp384 --auth bio > ~/.ssh/my-homelab-key.pub
```

The LaunchAgent's `ProgramArguments` gets one `--label` pair per key:

```xml
        <string>serve</string>
        <string>--label</string>
        <string>my-github-key</string>
        <string>--label</string>
        <string>my-homelab-key</string>
        <string>--cert</string>
        <string>__HOME__/.ssh/my-homelab-key-cert.pub</string>
```

The agent refuses to start when a label repeats, two labels name the same key, or a label names no key.
launchd rereads the plist only at bootstrap, so a changed plist needs `launchctl bootout gui/$(id -u)/dev.hausler.ssh-enclave-agent` before the `bootstrap` command above.

The Host blocks share `IdentityAgent` and differ in `IdentityFile`:

```
Host github.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentityFile ~/.ssh/my-github-key
  IdentitiesOnly yes

Host host1.example.com host2.example.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentityFile ~/.ssh/my-homelab-key
  IdentitiesOnly yes
```

ssh reads `~/.ssh/my-homelab-key.pub` and `~/.ssh/my-homelab-key-cert.pub` for the second block, and the agent signs with the key that matches.
A `--cert` file can hold certificates for any of the keys, because the agent matches each certificate to its key by public key.

### Post-quantum keys

An `ssh-mldsa87-p384` key signs every request with both an ML-DSA-87 key and an ECDSA P-384 key, and a server accepts the signature only when both halves verify.
[OpenSSH 10.7](https://www.openssh.org/releasenotes.html) added the type, and on macOS 26 or later the agent keeps both private keys in the Secure Enclave:

```sh
ssh-enclave-agent create --label my-pqc-key --type ssh-mldsa87-p384 --auth bio > ~/.ssh/my-pqc-key.pub
```

The public key line is about 3,650 characters long.
A Host block selects the key, as for a P-384 key:

```
Host host1.example.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentityFile ~/.ssh/my-pqc-key  # no .pub, so ssh also finds my-pqc-key-cert.pub
  IdentitiesOnly yes
```

Every OpenSSH program that handles the key must be 10.7 or later: the client's ssh, `ssh-add`, and `ssh-keygen`, the server's sshd, and any CA's `ssh-keygen`.
Apple's `/usr/bin/ssh` in macOS 27.2 is OpenSSH 10.5, which skips these keys, and Homebrew's `openssh` is 10.7.
GitHub doesn't accept the type yet, so a `github.com` Host block keeps its P-384 key.

### Agent forwarding

`ForwardAgent yes` on a host that uses this agent forwards this socket, so root on that host can request signatures from every key on it while the connection is open.
Leaving `ForwardAgent` off for these hosts is recommended, and `ProxyJump` reaches a host behind another one without forwarding.
A key made with `--auth bio` or `--auth presence` makes each signature visible, because it waits for Touch ID or the login password.

### Commit signing

git signs by running `gpg.ssh.program`, and `ssh-keygen` finds an agent only through `SSH_AUTH_SOCK`.
`contrib/enclave-ssh-keygen` runs `ssh-keygen` with `SSH_AUTH_SOCK` set to this agent, so the rest of the shell keeps its default agent.

```sh
git config --global gpg.format ssh
git config --global user.signingkey "$HOME/.ssh/<key-name>.pub"
git config --global gpg.ssh.program "$(command -v enclave-ssh-keygen)"
git config --global commit.gpgsign true
```

GitHub marks the commits verified once `~/.ssh/<key-name>.pub` is also added there as a signing key.

### Certificates

A certificate from an OpenSSH CA goes in `~/.ssh/<key-name>-cert.pub`, the file the LaunchAgent passes with `--cert`.
The agent rereads that file on every request, so a CA that reissues short-lived certificates needs no agent restart, and an expired certificate is no longer offered.
A new or reissued certificate needs no Touch ID, because the CA signs it with its own key, and each login still asks once for a `bio` or `presence` key.
A line that doesn't parse as a complete user certificate is skipped, so the key and any other certificates stay listed.
Each listing logs the number of keys, how many of the certificates it read are offered, and why each of the others isn't.
A file that can't be read, and the number of lines in it that aren't usable certificates, are logged too.
An agent that serves no certificates runs without `--cert`, which avoids a log line about the missing file.
The agent refuses to sign for a certificate that has expired or left the file, and logs which.
Hosts that trust the CA accept the certificate, and hosts with the public key in `authorized_keys` accept the plain key.

### Upgrades

A newly installed build takes over after a restart:

```sh
brew upgrade --cask ssh-enclave-agent
launchctl kickstart -k gui/$(id -u)/dev.hausler.ssh-enclave-agent
```

`kickstart` keeps the plist that launchd already loaded.
A plist from an older version is generated again with the `sed` command in Setup, and then `launchctl bootout gui/$(id -u)/dev.hausler.ssh-enclave-agent` and the `bootstrap` command load it.
The agent exits on a flag it doesn't take, so an outdated plist makes launchd restart it repeatedly.

## Supported requests

`ssh-add -L` and ssh see each key in `--label` order, each followed by its currently valid certificates.
A signature comes from whichever key ssh asks for, directly or through one of its certificates.
The agent refuses everything else, such as `ssh-add` adding a key or `ssh-add -d` removing one, and ssh works without those.

## Releases

Each [release](https://github.com/micahhausler/ssh-enclave-agent/releases) has an Apple silicon binary, a source tarball, their build info, and sha256 sums.
The binary is signed with the Developer ID of team `B4522H6493` and notarized.
A build from source is ad-hoc signed, and needs no Developer ID.

## Reproducible build

`scripts/build.sh` builds a release binary that doesn't depend on the directory it is built in.
A release's `BUILD-INFO.txt` names the source commit, the macOS, Xcode, Swift, and SDK versions, and the sha256 of the binary without its signature.
With the same versions, these commands rebuild that binary and remove its signature:

```sh
tar -xzf ssh-enclave-agent-X.Y.Z.tar.gz
cp "$(ssh-enclave-agent-X.Y.Z/scripts/build.sh)" rebuilt
codesign -f -s - -i ssh-enclave-agent rebuilt
codesign --remove-signature rebuilt
shasum -a 256 rebuilt
```

The printed sha256 matches `unsigned binary sha256` in `BUILD-INFO.txt`.
The same two `codesign` commands on a copy of the released binary give that sha256 too.
A different Xcode or Swift version can produce a different binary from the same source.

The source tarball is `git archive` of the tagged commit, so these two commands print the same sha256 in a checkout that has the tag:

```sh
gzip -dc ssh-enclave-agent-X.Y.Z.tar.gz | shasum -a 256
git -c tar.umask=0002 archive --prefix=ssh-enclave-agent-X.Y.Z/ vX.Y.Z | shasum -a 256
```

## Why not `sc_auth` and `/usr/lib/ssh-keychain.dylib`

macOS ships `sc_auth` to create Secure Enclave identities and `/usr/lib/ssh-keychain.dylib` to expose them to OpenSSH.

- **No P-384 or post-quantum keys.** Per `ssh-keychain(8)`, `/usr/lib/ssh-keychain.dylib` exposes only RSA keys over PKCS#11 and `sk-ecdsa-sha2-nistp256` keys over its Security Key module, so it can't serve `ecdsa-sha2-nistp384` (including `sc_auth`'s `p-384-ne` keys) or `ssh-mldsa87-p384` keys.
- **No post-quantum key creation.** `sc_auth create-ctk-identity` supports only `p-256`, `p-384`, `p-521`, `p-256-ne`, and `p-384-ne`.
- **No password fallback for Touch ID.** `sc_auth`'s `-t` flag accepts only `bio` or `none`, while `ssh-enclave-agent create --auth presence` falls back to the login password when Touch ID isn't available.
- **All token identities exposed by default.** `ssh-keychain.dylib` offers every valid token identity unless filtered by hash in `KEYCHAIN_CERTIFICATES` or `~/.ssh/sshkeychain.plist`, whereas `ssh-enclave-agent` serves only the keys passed with `--label`.
- **Provider library instead of an ssh-agent.** `ssh-keychain.dylib` isn't an ssh-agent socket, so it can't dynamically serve and expire OpenSSH `--cert` files or work via `SSH_AUTH_SOCK` alone.

Existing `sc_auth` P-384 identities still work with `--label`.

## License

ssh-enclave-agent is licensed under the [Apache License 2.0](LICENSE).
[CONTRIBUTING.md](CONTRIBUTING.md) covers building, testing, and sending changes.
