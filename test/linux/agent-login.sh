#!/usr/bin/env bash
# Logs in to the harness sshd through ssh-enclave-agent, with the plain key and then with a certificate alone.
set -euo pipefail

usage() {
  cat <<'EOF'
usage: agent-login.sh SOCKET PUB CERT

  SOCKET  the agent's socket
  PUB     the key's public key file
  CERT    the file the agent reads with --cert; this script writes a certificate for PUB there
EOF
}

(($# == 3)) || { usage >&2; exit 2; }
sock="$1" pub="$2" cert="$3"
[[ -S "$sock" ]] || { echo "agent-login.sh: no socket at $sock" >&2; exit 1; }
[[ -r "$pub" ]] || { echo "agent-login.sh: can't read $pub" >&2; exit 1; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export HARNESS_WORK="${HARNESS_WORK:-$here/_scratch}"
user="${HARNESS_USER:-testuser}"
bin="$(brew --prefix)/bin"
dir="$HARNESS_WORK/agent-login"

rm -rf "$dir"
mkdir -p "$dir"
chmod 0700 "$dir"
trap '"$here/run.sh" down' EXIT

echo "== plain key"
"$here/run.sh" up --authorized-keys "$pub" --ca none
"$here/run.sh" ssh --agent "$sock" --identity "$pub" -- echo key-ok

echo "== certificate only"
"$bin/ssh-keygen" -q -t ed25519 -N '' -C agent-login-ca -f "$dir/ca"
cp "$pub" "$dir/key.pub"
"$bin/ssh-keygen" -q -s "$dir/ca" -I agent-login -n "$user" -V +10m "$dir/key.pub"
cp "$dir/key-cert.pub" "$cert"
"$here/run.sh" keys --authorized-keys none --ca "$dir/ca.pub"
"$here/run.sh" ssh --agent "$sock" --identity "$cert" -- echo cert-ok

echo "== sshd log"
"$here/run.sh" logs | grep -E 'Accepted|Failed' || true
