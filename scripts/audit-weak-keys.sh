#!/bin/sh
# audit-weak-keys.sh — find and classify SSH/GPG keys using weak
# 256-bit curves (P-256 / Ed25519 / Curve25519 / sk-*) or deprecated
# types, across user homes, authorized_keys, ssh-agents, and host
# keys — then confirm LIVE what the local sshd actually accepts and
# negotiates (not just config files).
#
# Technique follows sethmlarson.dev "How to find and upgrade 256-bit
# curve keys" (+ HN discussion): agent listing AND filesystem scan
# (agent only reports loaded keys), ssh -Q key-sig for capability,
# ssh -vv loopback for negotiated algorithms, sshd -T for the
# effective acceptance lists.
#
# Portable POSIX sh (dash/busybox/FreeBSD+NetBSD base sh).
# Exit codes: 0 = no weak keys found, 1 = weak keys found,
#             2 = usage error. Missing tools never abort.
#
# Usage: audit-weak-keys.sh [--live] [-u user] [-q] [-h]
#   --live   also run sshd -T + loopback ssh -vv validation (default on)
#   --no-live  audit only
#   -u USER  scan only this user's ~/.ssh (default: all users found)

set -u

LIVE=1
QUIET=0
ONLY_USER=""

usage() {
  cat <<'EOF'
audit-weak-keys.sh — audit + live-validate SSH/GPG key strength
  --live      include live checks (sshd -T, loopback ssh -vv) [default]
  --no-live   audit only
  -u USER     restrict the user-dir scan to one account
  -q          quiet: only findings
  -h          this help
Findings printed as TYPE|user|file|keytype|bits|class|upgrade_to.
EOF
}

while [ $# -gt 0 ]; do
  case $1 in
    --live) LIVE=1; shift ;;
    --no-live) LIVE=0; shift ;;
    -u) ONLY_USER=$2; shift 2 ;;
    -q) QUIET=1; shift ;;
    -h) usage; exit 0 ;;
    -*) echo "unknown flag $1" >&2; usage >&2; exit 2 ;;
    *) echo "unexpected arg $1" >&2; usage >&2; exit 2 ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }
WEAK=0

# --- Classification: returns class on stdout ---------------------------
classify() { # $1=keytype-token $2=bits
  case $1 in
    *MLDSA*|*ML-DSA*|*mldsa*|*ml-dsa*) echo "pq_auth" ;;
    sk-ssh-ed25519*|sk-ecdsa-sha2-nistp256*|ssh-ed25519|*ed25519*|ED25519)
      echo "weak_256" ;;
    ecdsa-sha2-nistp256*|ECDSA)
      [ "${2:-0}" -lt 384 ] 2>/dev/null && echo "weak_256" || echo "classical_floor_ok" ;;
    ecdsa-sha2-nistp384*|ecdsa-sha2-nistp521*) echo "classical_floor_ok" ;;
    ssh-dss*|DSA) echo "deprecated" ;;
    ssh-rsa|rsa-sha2-*|RSA)
      [ "${2:-4096}" -lt 3072 ] 2>/dev/null && echo "deprecated" || echo "classical_floor_ok" ;;
    *) echo "unknown" ;;
  esac
}

upgrade_to() { # $1=class — printed per finding
  if [ "$1" = "pq_auth" ]; then echo "none"
  elif ssh -Q key-sig 2>/dev/null | grep -q 'ssh-mldsa44-ed25519'; then
    echo "ssh-mldsa44-ed25519"
  else
    echo "ecdsa-sha2-nistp384"
  fi
}

emit() { # $1=kind $2=user $3=file $4=keytype $5=bits $6=class
  printf '%s|%s|%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" "$5" "$6" "$(upgrade_to "$6")"
  case "$6" in weak_256|deprecated) WEAK=1 ;; esac
}

# --- User dirs ---------------------------------------------------------
if [ -n "$ONLY_USER" ]; then
  _h=$(getent passwd "$ONLY_USER" 2>/dev/null | cut -d: -f6)
  [ -n "$_h" ] && DIRS="$_h/.ssh" || DIRS="/home/$ONLY_USER/.ssh"
else
  DIRS=$(ls -d /home/*/.ssh /root/.ssh /usr/local/home/*/.ssh \
               /var/home/*/.ssh /usr/pkg/home/*/.ssh 2>/dev/null)
fi

for d in $DIRS; do
  [ -d "$d" ] || continue
  u=$(basename "$(dirname "$d")")

  # *.pub sidecars
  for f in "$d"/*.pub; do
    [ -f "$f" ] || continue
    out=$(ssh-keygen -lf "$f" 2>/dev/null) || continue
    bits=$(printf '%s' "$out" | awk '{print $1}')
    kt=$(printf '%s' "$out" | sed -n 's/.*(\([^)]*\)).*/\1/p')
    emit "USERKEY" "$u" "$f" "$kt" "$bits" "$(classify "$kt" "$bits")"
  done

  # authorized_keys*
  for f in "$d"/authorized_keys "$d"/authorized_keys2; do
    [ -f "$f" ] || continue
    while IFS= read -r line; do
      case "$line" in ''|\#*) continue ;; esac
      kt=$(printf '%s\n' "$line" | awk '{for(i=1;i<=NF;i++) if ($i ~ /^(ssh-|ecdsa-|sk-|mldsa)/) {print $i; break}}')
      [ -n "$kt" ] && emit "AUTHKEY" "$u" "$f" "$kt" "" "$(classify "$kt" "")"
    done < "$f"
  done

  # private keys (no passphrase attempt — -P '' only)
  for f in "$d"/id_*; do
    [ -f "$f" ] || continue
    case "$f" in *.pub|*.ppk) continue ;; esac
    pub=$(ssh-keygen -y -P '' -f "$f" 2>/dev/null)
    if [ -n "$pub" ]; then
      kt=$(printf '%s' "$pub" | awk '{print $1}')
      emit "PRIVKEY" "$u" "$f" "$kt" "" "$(classify "$kt" "")"
    elif grep -q 'PRIVATE KEY' "$f" 2>/dev/null; then
      emit "PRIVKEY" "$u" "$f" "encrypted-or-unknown" "" "unknown"
    fi
  done
done

# --- ssh-agent (loaded keys only — Larson's primary command) -----------
for s in "${SSH_AUTH_SOCK:-}" /tmp/ssh-*/agent.*; do
  [ -S "$s" ] || continue
  SSH_AUTH_SOCK="$s" ssh-add -L 2>/dev/null | while IFS= read -r line; do
    kt=$(printf '%s' "$line" | awk '{print $1}')
    emit "AGENT" "$(basename "$(dirname "$s")")" "$s" "$kt" "" "$(classify "$kt" "")"
  done
done

# --- GPG keys (Larson's second command) --------------------------------
if have gpg; then
  for d in $DIRS; do
    u=$(basename "$(dirname "$d")")
    [ -d "$(dirname "$d")/.gnupg" ] || continue
    su -s /bin/sh -c 'gpg -k --keyid-format long 2>/dev/null' "$u" 2>/dev/null \
      | grep -E '^(pub|sub|sec|ssb)[#>]? +[^/ ]*(25519|256)' \
      | grep -viE 'ky[0-9]|dil[0-9]|ml-?kem|ml-?dsa' \
      | while IFS= read -r line; do
          emit "GPGKEY" "$u" "-" "-" "" "weak_256"
        done
  done
  # also the invoking user
  gpg -k --keyid-format long 2>/dev/null \
    | grep -E '^(pub|sub|sec|ssb)[#>]? +[^/ ]*(25519|256)' \
    | grep -viE 'ky[0-9]|dil[0-9]|ml-?kem|ml-?dsa' \
    | while IFS= read -r line; do emit "GPGKEY" "$(id -un 2>/dev/null)" "-" "-" "" "weak_256"; done
fi

# --- Host keys ----------------------------------------------------------
for f in /etc/ssh/ssh_host_*_key.pub /usr/local/etc/ssh/ssh_host_*_key.pub /usr/pkg/etc/ssh/ssh_host_*_key.pub; do
  [ -f "$f" ] || continue
  out=$(ssh-keygen -lf "$f" 2>/dev/null) || continue
  bits=$(printf '%s' "$out" | awk '{print $1}')
  kt=$(printf '%s' "$out" | sed -n 's/.*(\([^)]*\)).*/\1/p')
  emit "HOSTKEY" "system" "$f" "$kt" "$bits" "$(classify "$kt" "$bits")"
done

# --- LIVE validation ----------------------------------------------------
if [ "$LIVE" = 1 ]; then
  [ "$QUIET" = 0 ] && echo "== live validation =="

  # capability: what signature algos does this OpenSSH offer?
  if have ssh; then
    if ssh -Q key-sig 2>/dev/null | grep -q 'ssh-mldsa44-ed25519'; then
      echo "capability: ssh-mldsa44-ed25519 supported (upgrade target available)"
    else
      echo "capability: no PQ signature — P-384 is the upgrade target (RSA-4096 for HW/password-manager-only paths)"
    fi
  fi

  # effective sshd acceptance lists
  SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
  if [ -x "$SSHD" ]; then
    EFF=$("$SSHD" -T 2>/dev/null | grep -iE '^(kexalgorithms|hostkeyalgorithms|pubkeyaccepted)' || true)
    [ -n "$EFF" ] && printf '%s\n' "$EFF" | sed 's/^/sshd -T: /'
  fi

  # negotiated algos on a real connection (KEXINIT runs before auth)
  if have ssh; then
    OUT=$(ssh -vv -o BatchMode=yes -o ConnectTimeout=5 \
          -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          127.0.0.1 true 2>&1 || true)
    printf '%s\n' "$OUT" | grep -oE 'kex: (algorithm|host key algorithm|server-sig-algs): \S+' \
      | sed 's/^/loopback: /'
  fi
fi

if [ "$WEAK" = 0 ]; then
  [ "$QUIET" = 0 ] && echo "no weak-256/deprecated keys found"
else
  echo "weak keys found — see findings above (upgrade_to column)"
fi
exit $WEAK
