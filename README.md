# ssh-enclave-agent

*An ssh-agent for keys that only a Mac's Secure Enclave can use.*

An SSH private key stored as a file in `~/.ssh` is exportable, so anything that can read the file can copy it and log in as you from another machine.
ssh-enclave-agent creates keys inside the [Secure Enclave](https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web), a separate processor in the Mac that never exposes a private key, and signs with them for `ssh` and `git`.

- **Post-quantum keys.** On macOS 26 or later, a key can pair P-384 with ML-DSA-87 for servers that run OpenSSH 10.7 or later.
- **Optional Touch ID for key use.** A Touch ID key prompts for every signature, and the prompt names the key.
- **Small trust footprint.** It is one Swift binary with no third-party dependencies, and releases are signed, notarized, and [reproducible from source](docs/releases.md#reproducible-build).
- **Temporary by design.** It bridges the gap until Linux distros, GitHub, and macOS support post-quantum Secure Enclave keys on their own, and the [retirement conditions](#retirement-conditions) say when you can stop using it.

## How it works

`ssh-enclave-agent create` creates a key in the Secure Enclave and prints its public half.
It saves a record file for each key in `~/Library/Application Support/ssh-enclave-agent/keys` containing metadata and the encrypted key.

`ssh-enclave-agent serve` runs in the background as a LaunchAgent and listens on `~/.ssh/enclave-agent.sock`.
Your SSH config points the hosts you choose at that socket, and other hosts keep using the agent and keys they use today.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/overview-dark@2x.png">
  <img alt="On the Mac, ssh or git sends the data to sign to ssh-enclave-agent, which passes it to the Secure Enclave. The Secure Enclave decrypts the private key and signs with it, can wait for you to approve with Touch ID, and returns only a signature, which goes back through the agent to ssh or git and on to an SSH or git server, where it is checked against the public key. ssh and git read the public key, my-key.pub, which you add to the remote once, and the agent reads the key record, my-key.json, which holds metadata and the encrypted key." src="docs/img/overview@2x.png" width="960">
</picture>

Each key has a label that commands, prompts, and logs use for it.

## Requirements

- An Apple silicon Mac with macOS 14 or later
- [Homebrew](https://brew.sh)
- Optionally, a Touch ID sensor, for keys that wait for a fingerprint

## Setup

1. Install the agent:

   ```sh
   brew tap micahhausler/ssh-enclave-agent https://github.com/micahhausler/ssh-enclave-agent
   brew trust micahhausler/ssh-enclave-agent
   brew install --cask ssh-enclave-agent
   ```

2. Create a key that asks for Touch ID, or pick another [signature prompt](#signature-prompts):

   ```sh
   ssh-enclave-agent create --label my-key --type ecdsa-sha2-nistp384 --auth bio > ~/.ssh/my-key.pub
   ```

3. Start the agent now and at every login:

   ```sh
   mkdir -p ~/Library/LaunchAgents
   sed -e "s|__BIN__|$(brew --prefix)/bin/ssh-enclave-agent|g" -e "s|__HOME__|$HOME|g" -e "s|__LABEL__|my-key|g" "$(brew --prefix)/share/ssh-enclave-agent/dev.hausler.ssh-enclave-agent.plist" > ~/Library/LaunchAgents/dev.hausler.ssh-enclave-agent.plist
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.hausler.ssh-enclave-agent.plist
   ```

4. Add `~/.ssh/my-key.pub` to your GitHub account, or to `~/.ssh/authorized_keys` on a server.

5. Point each host that uses the key at the agent in `~/.ssh/config`. For a server, its hostname goes in place of `github.com`:

   ```
   Host github.com
       IdentityAgent ~/.ssh/enclave-agent.sock
       IdentityFile ~/.ssh/my-key.pub
       IdentitiesOnly yes
   ```

6. Connect, and touch the sensor if macOS asks. For a server, the command is `ssh user@host`:

   ```sh
   ssh -T git@github.com
   ```

## Common tasks

### Signature prompts

`--auth` sets what each signature waits for, and it can't be changed after the key is created.

| `--auth` | Each signature waits for |
| --- | --- |
| `bio` | Touch ID |
| `presence` | Touch ID or the login password |
| `none` | Nothing, for unattended jobs |

A `bio` key can't sign while the sensor is out of reach, such as on a closed laptop.

### Git commit signing

`enclave-ssh-keygen`, installed with the agent, runs `ssh-keygen` against the agent's socket:

```sh
git config --global gpg.format ssh
git config --global gpg.ssh.program enclave-ssh-keygen
git config --global user.signingkey ~/.ssh/my-key.pub
git config --global commit.gpgsign true
```

The last line is optional and signs every commit, which means a prompt per commit with a `bio` or `presence` key.
GitHub shows the commits as verified once the public key is also added there as a signing key.

### More keys

One agent serves every key.
Another key is created and added to the server or GitHub as in [setup steps 2 and 4](#setup), with its own label and `.pub` file, and a host uses it once its `~/.ssh/config` block names that file.
The agent serves it once its label follows the existing `--label` pair in `ProgramArguments` in `~/Library/LaunchAgents/dev.hausler.ssh-enclave-agent.plist`:

```xml
<string>--label</string>
<string>my-other-key</string>
```

A certificate for that key adds `--cert` and an absolute path the same way.
These commands reload the agent after any change to the file:

```sh
launchctl bootout gui/$(id -u)/dev.hausler.ssh-enclave-agent
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.hausler.ssh-enclave-agent.plist
```

A P-384 key made with Apple's [`sc_auth`](#comparison-with-sc_auth) works by its label in the same way, and `ssh-enclave-agent public-key --label LABEL > ~/.ssh/LABEL.pub` saves its `.pub`.

### Certificates

A key can also carry an OpenSSH certificate.
For `my-key`, the LaunchAgent from setup already reads `~/.ssh/my-key-cert.pub`, the name `ssh-keygen -s` gives a certificate for `my-key.pub`.
The host's block in `~/.ssh/config` names it too:

```
    CertificateFile ~/.ssh/my-key-cert.pub
```

A new or renewed certificate needs no restart, and an expired one isn't offered.

### Post-quantum keys

An `ssh-mldsa87-p384` key signs with both ML-DSA-87 and P-384 behind one prompt.
It needs macOS 26 or later, and OpenSSH 10.7 or later on the Mac and the server.
Apple's `ssh` is older and GitHub doesn't accept the type yet, so connections from Apple's `ssh` and to GitHub need a P-384 key.

```sh
brew install openssh
ssh-enclave-agent create --label my-pqc-key --type ssh-mldsa87-p384 --auth bio > ~/.ssh/my-pqc-key.pub
```

The key then needs adding to the agent as in [More keys](#more-keys), to the server's `authorized_keys`, and to the server's block in `~/.ssh/config`.
The connection uses Homebrew's `ssh`:

```sh
$(brew --prefix)/bin/ssh user@host
```

### Upgrades

```sh
brew upgrade --cask ssh-enclave-agent
launchctl kickstart -k gui/$(id -u)/dev.hausler.ssh-enclave-agent
```

### Key deletion

Deletion is permanent.

1. Take the key's `--label` and `--cert` out of `ProgramArguments`, because the agent won't start with a label it can't find.
2. Reload the agent as in [More keys](#more-keys), which stops it serving the key.
3. Delete the key, with the fingerprint that `list` prints:

   ```sh
   ssh-enclave-agent list
   ssh-enclave-agent delete --label my-other-key --fingerprint SHA256:...
   ```

The agent needs at least one label, so deleting the only key starts with the first two [Uninstall](#uninstall) commands instead of steps 1 and 2.

## Commands

| Command | What it does |
| --- | --- |
| `create --label LABEL --type TYPE --auth AUTH` | Creates a key and prints its public key |
| `list` | Lists the keys that `create` made |
| `public-key --label LABEL...` | Prints the public key for each label |
| `serve --label LABEL... [--cert PATH]...` | Serves the labeled keys |
| `delete --label LABEL --fingerprint SHA256:...` | Deletes a key permanently |

## Security

- **Keys stay on one Mac.** A backup can't restore a key to another Mac or after the Secure Enclave is reset, so keep a second way in to anything the key unlocks.
- **A `none` key signs for any process running as you.** `bio` and `presence` require your approval for each signature, and the prompt names the key but not the process or host asking.
- **The socket is private to your user.** The agent rejects connections from other users.
- **Agent forwarding shares the keys.** A host you forward the agent to can request signatures while you're connected.

[docs/key-records.md](docs/key-records.md) covers the record format, and its [threat model](docs/key-records.md#threat-model) covers what protects a key.
Report a vulnerability privately through the repository's Security tab.

## Troubleshooting

The agent logs to `~/Library/Logs/ssh-enclave-agent.log`, and this command lists the keys and certificates it is offering:

```sh
SSH_AUTH_SOCK=~/.ssh/enclave-agent.sock ssh-add -l
```

- **`can't read ...-cert.pub` in the log** is harmless when you don't use a certificate.
- **`another agent is already listening`** means the LaunchAgent is running, and only one agent can use the socket.
- **An `ssh-mldsa87-p384` key is missing from `ssh-add -l`** when `ssh-add` is older than OpenSSH 10.7, and `$(brew --prefix)/bin/ssh-add` lists it.
- **A hanging `ssh`** is usually waiting on a Touch ID prompt.

## Comparison with `sc_auth`

macOS can create Secure Enclave keys with `sc_auth` and offer them to `ssh` through `/usr/lib/ssh-keychain.dylib`.
As of macOS 27.2, that library can't serve P-384 or post-quantum keys, and offers every key unless you filter it.
ssh-enclave-agent also serves OpenSSH certificates to clients that get them from an agent, including over agent forwarding, and picks up renewed ones without a restart.

## Retirement conditions

_The following is the current state as of January 2027._

ssh-enclave-agent is primarily a bridge until macOS, OpenSSH, and GitHub all support post-quantum keys from a Secure Enclave on their own.
I plan to sunset maintaining this project once all of the following conditions are met:

- **Stable releases of major Linux distros ship OpenSSH releases that support post-quantum key types compatible with a Secure Enclave.**
  OpenSSH 10.7 or later supports `ssh-mldsa87-p384`, but no stable release of a major Linux distro ships it yet.
- **GitHub accepts the same post-quantum key type that a Secure Enclave can sign with, and that OpenSSH supports.**
  GitHub does not yet accept any post-quantum key types.
- **macOS can create the post-quantum key and sign with it.**
  `sc_auth` has to create ML-DSA or hybrid keys, and Apple's `ssh` has to support using them through `/usr/lib/ssh-keychain.dylib` or a replacement.

The last condition may also depend on OpenSSH.
Apple's library presents its keys as FIDO security keys (`sk-` types), and OpenSSH has no post-quantum `sk-` type yet.
If Apple keeps that design, OpenSSH has to add one, and GitHub and Linux servers have to accept it.

Secure Enclave keys can't be exported, so each server and GitHub will need a new key before you [uninstall](#uninstall) the agent.

## Uninstall

```sh
launchctl bootout gui/$(id -u)/dev.hausler.ssh-enclave-agent
rm ~/Library/LaunchAgents/dev.hausler.ssh-enclave-agent.plist
brew uninstall --cask ssh-enclave-agent
```

The `Host` blocks from setup come out of `~/.ssh/config` too.
With [git commit signing](#git-commit-signing) set up, git also needs these settings removed, or signing fails:

```sh
git config --global --unset gpg.format
git config --global --unset gpg.ssh.program
git config --global --unset user.signingkey
git config --global --unset commit.gpgsign
```

Keys stay on the Mac unless you [delete them](#key-deletion) first.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers building, testing, and sending changes.

## License

ssh-enclave-agent is licensed under the [Apache License 2.0](LICENSE).
