#!/usr/bin/env bash
# verify-tls.sh — check negotiated TLS 1.3 group on host:port.
# POSIX-ish bash; degrades gracefully on openssl <3.5.
# Exit 0 = expected group negotiated; 1 = not negotiated/failure; 2 = usage.
set -u

EXPECT=${PQC_EXPECT_GROUP:-X25519MLKEM768}
TLS_GROUPS=${PQC_TLS_GROUPS:-X25519MLKEM768:X25519:prime256v1:secp384r1}
ALL=0
VERBOSE=0

usage() {
  cat <<'EOF'
verify-tls.sh host:port [-g expected-group] [--all-groups] [-v] [-h]
  Checks `openssl s_client -groups <grp> -tls1_3 -connect host:port`
  and reports the negotiated group. --all-groups sweeps the full list.
  Env: PQC_EXPECT_GROUP, PQC_TLS_GROUPS
EOF
}

while [ $# -gt 0 ]; do
  case $1 in
    --all-groups) ALL=1; shift ;;
    -g) EXPECT=$2; shift 2 ;;
    -v) VERBOSE=1; shift ;;
    -h) usage; exit 0 ;;
    -*) echo "unknown flag $1" >&2; usage >&2; exit 2 ;;
    *) TARGET=$1; shift ;;
  esac
done

[ -n "${TARGET:-}" ] || { usage >&2; exit 2; }
HOST=${TARGET%%:*}; PORT=${TARGET##*:}
[ "$HOST" = "$TARGET" ] && PORT=443

command -v openssl >/dev/null 2>&1 || { echo "openssl not found" >&2; exit 2; }

OSSL_VER=$(openssl version 2>/dev/null | awk '{print $2}')
case "$OSSL_VER" in
  3.[0-4]*|2.*|1.*) echo "warn: local openssl $OSSL_VER <3.5 — group enumeration may be incomplete" ;;
esac

probe() { # probe group -> negotiated group or FAIL
  g=$1
  out=$(printf '' | openssl s_client -groups "$g" -tls1_3 -connect "$HOST:$PORT" -brief </dev/null 2>&1)
  rc=$?
  neg=$(printf '%s' "$out" | grep -oE 'Negotiated TLS1\.3 group: [^ ]+|Server Temp Key: [^,]+' | head -1)
  [ "$VERBOSE" = 1 ] && printf '%s\n' "$out" | tail -5
  if printf '%s' "$neg" | grep -qiE 'X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM|mlkem|x25519_mlkem|p256_mlkem|p384_mlkem'; then
    echo "PASS $HOST:$PORT group=$g -> ${neg:-hybrid negotiated}"
    return 0
  fi
  if [ $rc -eq 0 ] && printf '%s' "$out" | grep -qi 'CONNECTION ESTABLISHED\|Protocol.*TLSv1.3'; then
    echo "FAIL $HOST:$PORT group=$g -> classical-only (${neg:-unknown})"
    return 1
  fi
  echo "FAIL $HOST:$PORT group=$g -> handshake failed"
  return 1
}

if [ "$ALL" = 1 ]; then
  rc_all=0
  OLDIFS=$IFS; IFS=:
  for g in $TLS_GROUPS; do
    probe "$g" || rc_all=1
  done
  IFS=$OLDIFS
  exit $rc_all
fi

probe "$EXPECT"
