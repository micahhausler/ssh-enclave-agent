# Linux sshd harness

This harness runs OpenSSH 10.7's sshd on Linux in an Apple `container` VM, so a Mac can log in to it with `ssh-mldsa87-p384` keys and certificates.
It is a manual check, not part of `swift test`, because GitHub's macOS runners can't run nested VMs.

## Requirements

- Apple's `container` CLI, with its service started by `container system start --enable-kernel-install`.
- Homebrew's OpenSSH 10.7 or later, because the scripts run `ssh`, `ssh-keygen`, and `ssh-agent` from `$(brew --prefix)/bin`.

## The image runs Wolfi's signed OpenSSH packages

The `Containerfile` starts from `cgr.dev/chainguard/wolfi-base`, pinned by digest, and installs Wolfi's `openssh-server`, `openssh-client`, and `openssh-keygen` at `10.7_p2-r1`.
`run.sh build` downloads the signed package index and packages on the host, and `apk` checks their signatures against the base image's keys inside the build.
The build works this way because `container` VMs may have no outbound network.
sshd accepts only public key and certificate logins for one test user, with the composite and P-384 types, and logs at `VERBOSE`.

## Commands

`run.sh` builds the image and drives one container:

| Command | What it does |
|---|---|
| `build` | Fetches the signed packages and builds the image. |
| `up [--authorized-keys PUB] [--ca CA_PUB]` | Starts sshd on `127.0.0.1:$HARNESS_PORT` and pins its host keys. |
| `keys [--authorized-keys PUB\|none] [--ca CA_PUB\|none]` | Replaces the user's `authorized_keys` or the trusted CA keys. |
| `ssh --agent SOCKET --identity PUB [--cert CERT] [-- COMMAND...]` | Logs in with Homebrew's ssh through that agent only. |
| `logs` | Prints the sshd log. |
| `down` | Stops and deletes the container. |

`HARNESS_PORT` (default 2222), `HARNESS_NAME`, `HARNESS_USER` (default `testuser`), and `HARNESS_WORK` (default `_scratch` here) change the defaults.
`ssh` ignores `~/.ssh/config` and `SSH_AUTH_SOCK`, and trusts only the host keys that `up` pinned.

## Checks

`smoke.sh` is the reference run with software keys in a throwaway `ssh-agent`.
It logs in with a plain key and with a certificate alone, confirms that sshd refuses the certificate once its CA is removed, and runs `ssh-keygen -Y sign` and `-Y verify`.

```sh
test/linux/run.sh build
test/linux/smoke.sh
```

`agent-login.sh SOCKET PUB CERT` logs in through ssh-enclave-agent.
It logs in with the plain key, then issues a certificate for it from a throwaway CA, writes it to `CERT`, and logs in with the certificate alone.
The agent serves the key with `--cert CERT`, and it rereads that file on every request.

```sh
ssh-enclave-agent serve --label LABEL --cert /tmp/LABEL-cert.pub
test/linux/agent-login.sh ~/.ssh/enclave-agent.sock LABEL.pub /tmp/LABEL-cert.pub
```

## The container is reachable only with throwaway keys

`up` publishes sshd only on `127.0.0.1`.
The VM also has an address on `container`'s host-only network, which the Mac can reach, but sshd there accepts only the keys and throwaway CA that a check installs, and no passwords.
