#!/usr/bin/env bash
# Linux sshd running OpenSSH 10.7 in an Apple `container` VM, for login tests.
set -euo pipefail

usage() {
  cat <<'EOF'
usage: run.sh COMMAND [ARGS]

  build                              fetch signed Wolfi packages on the host and build the image
  up [--authorized-keys PUB] [--ca CA_PUB]
                                     start sshd on 127.0.0.1:$HARNESS_PORT and pin its host keys
  keys [--authorized-keys PUB|none] [--ca CA_PUB|none]
                                     replace the user's authorized_keys or the trusted CA keys
  ssh --agent SOCKET --identity PUB [--cert CERT] [--option OPT]... [-- COMMAND...]
                                     log in with Homebrew ssh through the given agent only
  logs                               print the sshd log
  down                               stop and delete the container

environment:
  HARNESS_PORT   host port on 127.0.0.1 (default 2222)
  HARNESS_NAME   container name (default ssh-enclave-agent-sshd)
  HARNESS_USER   login user (default testuser)
  HARNESS_WORK   scratch directory (default _scratch next to this script)
EOF
}

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
port="${HARNESS_PORT:-2222}"
name="${HARNESS_NAME:-ssh-enclave-agent-sshd}"
user="${HARNESS_USER:-testuser}"
work="${HARNESS_WORK:-$here/_scratch}"
image="${name}:openssh-10.7"
openssh_version="10.7_p2-r1"
base_image="cgr.dev/chainguard/wolfi-base@sha256:046a67617955321254c25dcffa15f1e0d237249e244286edebf0e3a4ea526a22"
wolfi_repo="https://packages.wolfi.dev/os"
arch="aarch64"
known_hosts="$work/known_hosts"

brew_bin() {
  local prefix
  prefix="$(brew --prefix)"
  echo "$prefix/bin"
}

die() { echo "run.sh: $*" >&2; exit 1; }

cmd_build() {
  local ctx="$work/build"
  rm -rf "$ctx"
  mkdir -p "$ctx/apks/$arch"
  cp "$here/Containerfile" "$here/sshd_config" "$here/entrypoint.sh" "$ctx/"

  curl -fsS --proto '=https' -o "$ctx/apks/$arch/APKINDEX.tar.gz" "$wolfi_repo/$arch/APKINDEX.tar.gz"

  # Resolve dependencies offline in the base image; apk checks the index signature.
  local plan
  plan="$(container run --rm -v "$ctx/apks:/repo:ro" "$base_image" \
    apk add --simulate --no-network --no-cache --repositories-file /dev/null -X /repo \
      "openssh-server=$openssh_version" "openssh-client=$openssh_version" "openssh-keygen=$openssh_version" 2>&1)"
  if grep -q -i untrusted <<<"$plan"; then
    die "Wolfi index signature did not verify"
  fi

  local pkg ver
  while read -r pkg ver; do
    curl -fsS --proto '=https' -o "$ctx/apks/$arch/$pkg-$ver.apk" "$wolfi_repo/$arch/$pkg-$ver.apk"
  done < <(sed -n 's/^([0-9]*\/[0-9]*) Installing \([^ ]*\) (\([^)]*\))$/\1 \2/p' <<<"$plan")

  container build --progress plain \
    --build-arg "OPENSSH_VERSION=$openssh_version" \
    --build-arg "TEST_USER=$user" \
    -t "$image" "$ctx"
}

# Copies a host file into the container, or empties the target for "none".
put_file() {
  local src="$1" dest="$2"
  if [[ "$src" == none ]]; then
    container exec "$name" sh -c ': > "$1"' sh "$dest"
  else
    [[ -r "$src" ]] || die "can't read $src"
    container exec -i "$name" sh -c 'cat > "$1" && chmod 0644 "$1"' sh "$dest" < "$src"
  fi
}

cmd_keys() {
  while (($#)); do
    case "$1" in
      --authorized-keys) put_file "$2" "/etc/ssh/authorized_keys/$user"; shift 2 ;;
      --ca) put_file "$2" /etc/ssh/trusted_user_ca_keys; shift 2 ;;
      *) die "unknown keys flag $1" ;;
    esac
  done
}

cmd_up() {
  container run -d --name "$name" -p "127.0.0.1:$port:22" "$image" >/dev/null
  local ready=0
  for _ in $(seq 1 60); do
    if "$(brew_bin)/ssh-keyscan" -T 1 -t ed25519 -p "$port" 127.0.0.1 >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.5
  done
  ((ready)) || die "sshd did not answer on 127.0.0.1:$port"

  mkdir -p "$work"
  container exec "$name" sh -c 'cat /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub' \
    | sed "s/^/[127.0.0.1]:$port /" > "$known_hosts"
  cmd_keys "$@"
}

cmd_ssh() {
  local agent="" identity="" cert=""
  local -a opts=()
  while (($#)); do
    case "$1" in
      --agent) agent="$2"; shift 2 ;;
      --identity) identity="$2"; shift 2 ;;
      --cert) cert="$2"; shift 2 ;;
      --option) opts+=(-o "$2"); shift 2 ;;
      --) shift; break ;;
      *) die "unknown ssh flag $1" ;;
    esac
  done
  [[ -n "$agent" && -n "$identity" ]] || die "ssh needs --agent and --identity"
  [[ -n "$cert" ]] && opts+=(-o "CertificateFile=$cert")
  [[ -f "$known_hosts" ]] || die "no pinned host keys; run up first"

  env -u SSH_AUTH_SOCK "$(brew_bin)/ssh" -F /dev/null \
    -p "$port" \
    -o "UserKnownHostsFile=$known_hosts" \
    -o GlobalKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=yes \
    -o "IdentityAgent=$agent" \
    -o IdentitiesOnly=yes \
    -o "IdentityFile=$identity" \
    -o BatchMode=yes \
    -o PasswordAuthentication=no \
    -o KbdInteractiveAuthentication=no \
    -o ControlMaster=no \
    -o ControlPath=none \
    ${opts[@]+"${opts[@]}"} \
    "$user@127.0.0.1" "$@"
}

cmd_logs() { container logs "$name"; }

cmd_down() {
  container stop "$name" >/dev/null 2>&1 || true
  container delete "$name" >/dev/null 2>&1 || true
  rm -f "$known_hosts"
}

(($#)) || { usage; exit 2; }
command="$1"; shift
case "$command" in
  build) cmd_build "$@" ;;
  up) cmd_up "$@" ;;
  keys) cmd_keys "$@" ;;
  ssh) cmd_ssh "$@" ;;
  logs) cmd_logs ;;
  down) cmd_down ;;
  -h|--help|help) usage ;;
  *) usage; exit 2 ;;
esac
