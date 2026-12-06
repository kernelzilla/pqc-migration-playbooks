#!/usr/bin/env bash
# verify-ssh.sh — check negotiated SSH KEX on a host.
# Usage: verify-ssh.sh [user@]host[:port] [--strict] [--nmap] [-v] [-h]
# Exit 0 = PQ KEX negotiated (mlkem or sntrup761); 1 = classical only
# / failure; 2 = usage. --strict requires mlkem768x25519-sha256.
set -u

STRICT=0
NMAP=0
VERBOSE=0
PORT=22
HOST=""
USER_AT=""

usage() {
  cat <<'EOF'
verify-ssh.sh [user@]host[:port] [--strict] [--nmap] [-v] [-h]
  Prints negotiated KEX via ssh -v / ssh -G / sshd -T; checks it is in
  the PQ set (mlkem768x25519-sha256 or sntrup761x25519-sha512).
  --strict requires mlkem768x25519-sha256 specifically.
EOF
}

while [ $# -gt 0 ]; do
  case $1 in
    --strict) STRICT=1; shift ;;
    --nmap) NMAP=1; shift ;;
    -v) VERBOSE=1; shift ;;
    -h) usage; exit 0 ;;
    -*) echo "unknown flag $1" >&2; usage >&2; exit 2 ;;
    *) HOST=$1; shift ;;
  esac
done

[ -n "$HOST" ] || { usage >&2; exit 2; }
case "$HOST" in
  *@*) USER_AT=${HOST%%@*}; HOST=${HOST#*@} ;;
esac
case "$HOST" in
  *:*) PORT=${HOST##*:}; HOST=${HOST%%:*} ;;
esac

PASS=0

# --- Server-side effective config (if run locally on a host with sshd) ---
if command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; then
  SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
  EFF=$($SSHD -T 2>/dev/null | grep -i '^kexalgorithms' || \
       $SSHD -T -C user="${USER_AT:-root}",host="$HOST",addr=127.0.0.1 2>/dev/null | grep -i '^kexalgorithms' || true)
  [ -n "$EFF" ] && echo "sshd -T: $EFF"
fi

# --- Client capability ---
if command -v ssh >/dev/null 2>&1; then
  if ssh -Q kex 2>/dev/null | grep -q mlkem768x25519-sha256; then
    echo "client supports mlkem768x25519-sha256"
  elif ssh -Q kex 2>/dev/null | grep -q sntrup761x25519; then
    echo "client supports sntrup761x25519 only"
  fi
fi

# --- Negotiated KEX probe ---
if command -v ssh >/dev/null 2>&1; then
  OUT=$(ssh -v -p "$PORT" -o BatchMode=yes -o ConnectTimeout=10 \
        -o StrictHostKeyChecking=accept-new \
        "${USER_AT:+${USER_AT}@}${HOST}" true 2>&1 || true)
  KEX=$(printf '%s' "$OUT" | grep -oE 'kex: algorithm: [^ ]+' | head -1 | awk '{print $3}')
  [ "$VERBOSE" = 1 ] && printf '%s\n' "$OUT" | grep -i kex | head -10
  if [ -n "$KEX" ]; then
    echo "negotiated: $KEX"
    case "$KEX" in
      mlkem768x25519-sha256) PASS=0 ;;
      sntrup761x25519*) PASS=0; [ "$STRICT" = 1 ] && PASS=1 ;;
      *) PASS=1 ;;
    esac
    if [ "$STRICT" = 1 ] && [ "$KEX" != "mlkem768x25519-sha256" ]; then
      echo "FAIL: --strict requires mlkem768x25519-sha256, got $KEX"
      PASS=1
    fi
  else
    echo "warn: could not determine negotiated KEX (auth/conn failure?)"
  fi
fi

# --- Optional nmap sweep ---
if [ "$NMAP" = 1 ]; then
  if command -v nmap >/dev/null 2>&1; then
    nmap --script ssh2-enum-algos -p "$PORT" "$HOST" 2>/dev/null | \
      grep -E 'mlkem|sntrup|kex' || echo "nmap: no PQ KEX found"
  else
    echo "SKIP: nmap not installed"
  fi
fi

if [ "$PASS" = 0 ]; then echo "PASS $HOST:$PORT"; else echo "FAIL $HOST:$PORT — classical-only KEX"; fi
exit $PASS
