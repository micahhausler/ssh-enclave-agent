# CLAUDE.md

This repository is ssh-enclave-agent, a macOS ssh-agent that serves Secure Enclave P-384 and `ssh-mldsa87-p384` keys and their OpenSSH certificates on one socket.
[CONTRIBUTING.md](CONTRIBUTING.md) has the build, layout, and conventions, and they apply to agents too.

## Commands

```sh
swift build
swift test
swift build -c release
```

Run `swift test` more than once after a change to `Server.swift` or the integration tests, because those tests share process-wide state such as the umask.

## Rules for agents

- Don't touch the user's live setup: `~/.ssh`, `~/Library/LaunchAgents`, `~/Library/Application Support/ssh-enclave-agent`, sc_auth identities, or the agent running on `~/.ssh/enclave-agent.sock`.
- Manual checks with a real key use `public-key --label LABEL`, and a `serve` check needs the user to stop the LaunchAgent first.
- Ask before creating or deleting an sc_auth identity, even a throwaway one.
- Tests call `/usr/bin/ssh-add` and `/usr/bin/ssh-keygen` by full path, because Homebrew's OpenSSH may come first on `PATH`. Tests that need OpenSSH 10.7 take its directory from `SSH_ENCLAVE_AGENT_OPENSSH_BIN` and skip without it.
- `README.md` may hold `<!--@claude ...-->` notes from the user; resolve each one, remove the comment, and reread the file before every edit because the user edits it live.
- The agent's `create` command makes `ecdsa-sha2-nistp384` and `ssh-mldsa87-p384` keys, whose records live in `~/Library/Application Support/ssh-enclave-agent/keys`, and the agent also serves `sc_auth` identities by label.
- Ask before running `create` or `delete`, because they change the user's real key records. The opt-in tests under `SSH_ENCLAVE_AGENT_TEST_CREATE=1` make throwaway keys in a temporary directory.
- Keep work-specific names, hostnames, and home paths out of every committed file.
- Don't commit or push unless the user asks.
