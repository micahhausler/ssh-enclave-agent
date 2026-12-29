# CLAUDE.md

This repository is ssh-enclave-agent, a macOS ssh-agent that serves Secure Enclave P-384 keys and their OpenSSH certificates on one socket.
[CONTRIBUTING.md](CONTRIBUTING.md) has the build, layout, and conventions, and they apply to agents too.

## Commands

```sh
swift build
swift test
swift build -c release
```

Run `swift test` more than once after a change to `Server.swift` or the integration tests, because those tests share process-wide state such as the umask.

## Rules for agents

- Don't touch the user's live setup: `~/.ssh`, `~/Library/LaunchAgents`, sc_auth identities, or the agent running on `~/.ssh/enclave-agent.sock`.
- Manual checks with a real key use `public-key --label LABEL`, and a `serve` check needs the user to stop the LaunchAgent first.
- Ask before creating or deleting an sc_auth identity, even a throwaway one.
- Tests call `/usr/bin/ssh-add` and `/usr/bin/ssh-keygen` by full path, because Homebrew's OpenSSH may come first on `PATH`.
- `README.md` may hold `<!--@claude ...-->` notes from the user; resolve each one, remove the comment, and reread the file before every edit because the user edits it live.
- The agent serves only `ecdsa-sha2-nistp384`; `ssh-mldsa87-p384` (OpenSSH 10.7) isn't implemented, and its ML-DSA-87 key would need CryptoKit because `sc_auth` can't create one.
- Keep work-specific names, hostnames, and home paths out of every committed file.
- Don't commit or push unless the user asks.
