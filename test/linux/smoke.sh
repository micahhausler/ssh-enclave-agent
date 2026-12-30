#!/usr/bin/env bash
# Checks the harness with a software ssh-mldsa87-p384 key in a throwaway ssh-agent.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export HARNESS_WORK="${HARNESS_WORK:-$here/_scratch}"
user="${HARNESS_USER:-testuser}"
bin="$(brew --prefix)/bin"
dir="$HARNESS_WORK/smoke"
unset SSH_AUTH_SOCK SSH_AGENT_PID

rm -rf "$dir"
mkdir -p "$dir"
chmod 0700 "$dir"
# Relative socket path, because sun_path holds only 104 bytes.
cd "$dir"
sock="agent.sock"

agent_pid=""
cleanup() {
  [[ -n "$agent_pid" ]] && kill "$agent_pid" 2>/dev/null || true
  "$here/run.sh" down
}
trap cleanup EXIT

"$bin/ssh-keygen" -q -t mldsa87-p384 -N '' -C smoke-user -f "$dir/user"
"$bin/ssh-keygen" -q -t mldsa87-p384 -N '' -C smoke-ca -f "$dir/ca"

"$bin/ssh-agent" -D -a "$sock" >/dev/null &
agent_pid=$!
for _ in $(seq 1 50); do [[ -S "$sock" ]] && break; sleep 0.1; done
SSH_AUTH_SOCK="$sock" "$bin/ssh-add" -q "$dir/user"
SSH_AUTH_SOCK="$sock" "$bin/ssh-add" -l

"$here/run.sh" up --authorized-keys "$dir/user.pub" --ca none

echo "== key in authorized_keys"
"$here/run.sh" ssh --agent "$sock" --identity "$dir/user.pub" -- echo key-ok

"$bin/ssh-keygen" -q -s "$dir/ca" -I smoke-cert -n "$user" -V +10m "$dir/user.pub"
"$bin/ssh-keygen" -L -f "$dir/user-cert.pub" | sed -n '1,3p'
SSH_AUTH_SOCK="$sock" "$bin/ssh-add" -q "$dir/user"
SSH_AUTH_SOCK="$sock" "$bin/ssh-add" -l
"$here/run.sh" keys --authorized-keys none --ca "$dir/ca.pub"

echo "== certificate only"
"$here/run.sh" ssh --agent "$sock" --identity "$dir/user-cert.pub" -- echo cert-ok

echo "== certificate without a trusted CA is refused"
"$here/run.sh" keys --ca none
if "$here/run.sh" ssh --agent "$sock" --identity "$dir/user-cert.pub" -- true 2>/dev/null; then
  echo "unexpected login" >&2
  exit 1
fi
echo refused-ok

echo "== sshd log"
"$here/run.sh" logs | grep -E 'Accepted|Failed|certificate|refusing|invalid' || true

echo "== ssh-keygen -Y sign and verify"
printf 'hello\n' > "$dir/msg"
SSH_AUTH_SOCK="$sock" "$bin/ssh-keygen" -Y sign -f "$dir/user.pub" -n file "$dir/msg"
printf '%s %s\n' smoke@example.com "$(cut -d' ' -f1,2 "$dir/user.pub")" > "$dir/allowed_signers"
"$bin/ssh-keygen" -Y verify -f "$dir/allowed_signers" -I smoke@example.com -n file -s "$dir/msg.sig" < "$dir/msg"
head -1 "$dir/msg.sig"
