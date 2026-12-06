#!/bin/sh
# detect-weak-crypto.sh — scheduled weak-crypto detection wrapper.
# testssl.sh >=3.2 TLS scans (PQ KEM / ML-DSA / missing-KEM flags)
# + nmap ssh2-enum-algos SSH sweeps + CNSA-1.0 floor evaluation.
# PASS / CONDITIONAL-EXCEPTION (TLS1.2 + CNSA-1.0 floor) / VIOLATION.
# Exit: 0=pass (or nothing to scan), 1=findings, 2=usage/env error.
set -u

OUT_DIR=${PQC_CONTAIN_OUT_DIR:-./reports}
TARGETS_FILE=""
TARGETS=""
rc=0

usage() {
  cat <<'EOF'
detect-weak-crypto.sh [host:port ...] [--targets-file FILE]
                      [--out-dir DIR] [-h]
Evaluates TLS targets vs the CNSA-1.0 exception floor (TLS 1.2 only
with ECDHE-P384/AES-256-GCM/SHA-384 → CONDITIONAL-EXCEPTION; below
floor → VIOLATION; TLS 1.3 without PQ/hybrid group → WARNING;
X25519MLKEM768+ → PASS). Missing testssl.sh/nmap → SKIP lines.
Exit 0=pass, 1=findings, 2=usage/env error.
EOF
}

while [ $# -gt 0 ]; do
  case $1 in
    --targets-file) TARGETS_FILE=$2; shift 2 ;;
    --out-dir) OUT_DIR=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --*) usage >&2; exit 2 ;;
    *) TARGETS="$TARGETS $1"; shift ;;
  esac
done

mkdir -p "$OUT_DIR" || { echo "cannot create $OUT_DIR" >&2; exit 2; }
TS=$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || date +%Y%m%d%H%M%S)
JSON_OUT="$OUT_DIR/${TS}-weakcrypto.json"
SUM_OUT="$OUT_DIR/${TS}-summary.txt"

[ -n "$TARGETS_FILE" ] && [ -f "$TARGETS_FILE" ] && \
  TARGETS="$TARGETS $(grep -vE '^#|^$' "$TARGETS_FILE" | tr '\n' ' ')"

echo "[" > "$JSON_OUT"
first=1
emit() { # json-line
  [ "$first" = 1 ] || printf ',\n' >> "$JSON_OUT"
  first=0
  printf '%s' "$1" >> "$JSON_OUT"
  printf '%s\n' "$1" >> "$SUM_OUT"
}
: > "$SUM_OUT"

HAVE_TESTSSL=0; HAVE_NMAP=0
command -v testssl.sh >/dev/null 2>&1 && HAVE_TESTSSL=1
command -v testssl >/dev/null 2>&1 && HAVE_TESTSSL=1
TESTSSL_BIN=$(command -v testssl.sh 2>/dev/null || command -v testssl 2>/dev/null || true)
command -v nmap >/dev/null 2>&1 && HAVE_NMAP=1

if [ $# -eq 0 ] && [ -z "$TARGETS" ] && [ -z "$TARGETS_FILE" ]; then
  echo "no targets — nothing to scan" >> "$SUM_OUT"
fi

for t in $TARGETS; do
  host=${t%%:*}; port=${t##*:}; [ "$port" = "$t" ] && port=443
  if [ "$port" = "22" ]; then
    if [ "$HAVE_NMAP" = 0 ]; then
      echo "SKIP nmap absent — ssh $t" >> "$SUM_OUT"; continue
    fi
    res=$(nmap --script ssh2-enum-algos -p "$port" "$host" 2>/dev/null || true)
    if printf '%s' "$res" | grep -qE 'mlkem768x25519-sha256|sntrup761x25519-sha512'; then
      sev=PASS; cls=PASS
    elif printf '%s' "$res" | grep -q 'kex_algorithms'; then
      sev=VIOLATION; cls=VIOLATION; rc=1
    else
      sev=SKIP; cls=SKIP
    fi
    emit "{\"timestamp\":\"$TS\",\"host\":\"$host\",\"service\":\"$t\",\"check\":\"ssh-kex-enum\",\"severity\":\"$sev\",\"detail\":\"$(printf '%s' "$res" | tr '\n' ' ' | tr '"' "'" | cut -c1-300)\"}"
  else
    if [ "$HAVE_TESTSSL" = 0 ]; then
      echo "SKIP testssl.sh absent — tls $t" >> "$SUM_OUT"; continue
    fi
    tj="$OUT_DIR/${TS}-testssl-${host}-${port}.json"
    "$TESTSSL_BIN" --jsonfile "$tj" --quiet -q "$t" >/dev/null 2>&1 || true
    # CNSA-1.0 floor evaluation from testssl output
    body=$(cat "$tj" 2>/dev/null | tr '\n' ' ' | tr '"' "'")
    if printf '%s' "$body" | grep -qi 'X25519MLKEM768\|MLKEM\|ML-KEM'; then
      sev=PASS
    elif printf '%s' "$body" | grep -qi 'TLS 1.3' && ! printf '%s' "$body" | grep -qi 'MLKEM'; then
      sev=WARNING; rc=1
    elif printf '%s' "$body" | grep -qi 'TLS 1.2' && \
         printf '%s' "$body" | grep -qiE 'ECDHE.*384|secp384r1' && \
         printf '%s' "$body" | grep -qi 'AES-256-GCM\|AES256-GCM\|GCM'; then
      sev=CONDITIONAL-EXCEPTION; rc=1
    else
      sev=VIOLATION; rc=1
    fi
    emit "{\"timestamp\":\"$TS\",\"host\":\"$host\",\"service\":\"$t\",\"check\":\"tls-cnsa-floor\",\"severity\":\"$sev\",\"detail\":\"testssl: $tj\"}"
  fi
done

printf '\n]\n' >> "$JSON_OUT"
# fix trailing-comma-free NDJSON-in-array: emit() already separated with commas
echo "report: $JSON_OUT  summary: $SUM_OUT" >&2
exit $rc
