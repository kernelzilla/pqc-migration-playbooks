#!/usr/bin/env bash
# pqc-ca.sh — standalone private/test-PKI CA bootstrap, issuance, and
# verification. Wraps OpenSSL >=3.5 ML-DSA (and opt-in oqsprovider
# composite) invocations. Keys stay on-host under DIR with 0700/0600.
# PRIVATE/TEST PKI ONLY — no public trust exists for PQ certs.
#
# Subcommands: init | issue | verify | inspect
# Exit: 0 ok, 1 error/verify-mismatch, 3 usage.
set -eu

OPENSSL_BIN=${PQC_OPENSSL_BIN:-openssl}
DIR=${PQC_CA_DIR:-./pqc-ca}
ALG=${PQC_CA_ALG:-mldsa65}
CN=${PQC_CA_CN:-"pqc private test root"}
SCOPE=${PQC_SCOPE_MARKER:-pqc-private-test-pki}
DAYS=${PQC_CA_DAYS:-3650}
LEAF_DAYS=${PQC_LEAF_DAYS:-365}
COMPOSITE=0

usage() {
  cat <<'EOF'
pqc-ca.sh — private/test-PKI CA tool (OpenSSL >=3.5; PRIVATE PKI ONLY)

  pqc-ca.sh init     [-d dir] [-a mldsa65|mldsa87|rsa3072|secp384r1|composite_alg] [-n CN] [--composite]
  pqc-ca.sh issue    -d dir -c csr.pem -o out.pem [-n leaf-cn]
  pqc-ca.sh verify   -d dir -f leaf.pem
  pqc-ca.sh inspect  -f cert.pem

Env: PQC_OPENSSL_BIN, PQC_CA_DIR, PQC_CA_ALG, PQC_CA_CN, PQC_SCOPE_MARKER
Composite algs need -provider oqsprovider and are EXPERIMENTAL
(draft-ietf-lamps-pq-composite-sigs — RFC Editor queue, OIDs may shift).
Exit 0=ok, 1=error, 3=usage.
EOF
}

openssl_ver() { "$OPENSSL_BIN" version 2>/dev/null | awk '{print $2}'; }
ver_ge_35() {
  v=$(openssl_ver | cut -d. -f1-2)
  [ "$(printf '%s\n3.5\n' "$v" | sort -V | head -1)" = "3.5" ]
}

is_composite() {
  case $ALG in rsa3072_mldsa44|p384_mldsa65|p521_mldsa87) return 0;; esac
  case $ALG in *_mldsa*) echo "ERROR: composite '$ALG' is not floor-compliant (whitelist: rsa3072_mldsa44 p384_mldsa65 p521_mldsa87)" >&2; exit 1;; esac
  return 1
}

provider_flags() {
  if [ "$COMPOSITE" = 1 ]; then printf '%s' "-provider oqsprovider -provider default"; else printf '%s' ""; fi
}

mldsa_gate() {
  case $ALG in mldsa*|*_mldsa*)
    if ! ver_ge_35 && [ "$COMPOSITE" = 0 ]; then
      echo "ERROR: ML-DSA requires OpenSSL >=3.5 (found $(openssl_ver)); use rsa3072/secp384r1 interim." >&2; exit 1
    fi ;;
  esac
}

cmd_init() {
  while [ $# -gt 0 ]; do case $1 in
    -d) DIR=$2; shift 2;; -a) ALG=$2; shift 2;; -n) CN=$2; shift 2;;
    --composite) COMPOSITE=1; shift;; *) usage >&2; exit 3;; esac; done
  is_composite && COMPOSITE=1
  mldsa_gate
  mkdir -p "$DIR" && chmod 700 "$DIR"
  ou=$SCOPE; [ "$COMPOSITE" = 1 ] && ou=experimental-composite
  case $ALG in
    secp384r1) KEYARGS="-newkey ec -pkeyopt ec_paramgen_curve:secp384r1" ;;
    rsa3072)   KEYARGS="-newkey rsa:3072" ;;
    *)         KEYARGS="-newkey $ALG" ;;
  esac
  # shellcheck disable=SC2086
  "$OPENSSL_BIN" req $KEYARGS -x509 -nodes $(provider_flags) \
    -keyout "$DIR/ca.key" -out "$DIR/ca.pem" \
    -subj "/CN=$CN/OU=$ou" -days "$DAYS"
  chmod 600 "$DIR/ca.key" && chmod 644 "$DIR/ca.pem"
  sig=$("$OPENSSL_BIN" x509 -in "$DIR/ca.pem" -noout -text | awk -F': ' '/Signature Algorithm/{print $2; exit}')
  echo "CA root: $DIR/ca.pem  Signature Algorithm: $sig"
}

cmd_issue() {
  CSR=""; OUT=""; LCN=""
  while [ $# -gt 0 ]; do case $1 in
    -d) DIR=$2; shift 2;; -c) CSR=$2; shift 2;; -o) OUT=$2; shift 2;;
    -n) LCN=$2; shift 2;; --composite) COMPOSITE=1; shift;;
    *) usage >&2; exit 3;; esac; done
  [ -f "$DIR/ca.pem" ] && [ -f "$DIR/ca.key" ] || { echo "ERROR: no CA in $DIR — run init first" >&2; exit 1; }
  [ -n "$CSR" ] && [ -n "$OUT" ] || { usage >&2; exit 3; }
  # shellcheck disable=SC2086
  "$OPENSSL_BIN" x509 -req -in "$CSR" -CA "$DIR/ca.pem" -CAkey "$DIR/ca.key" \
    -CAcreateserial -out "$OUT" -days "$LEAF_DAYS" $(provider_flags) 2>/dev/null
  sig=$("$OPENSSL_BIN" x509 -in "$OUT" -noout -text | awk -F': ' '/Signature Algorithm/{print $2; exit}')
  echo "Issued: $OUT  Signature Algorithm: $sig"
}

cmd_verify() {
  LEAF=""
  while [ $# -gt 0 ]; do case $1 in
    -d) DIR=$2; shift 2;; -f) LEAF=$2; shift 2;; *) usage >&2; exit 3;; esac; done
  [ -n "$LEAF" ] || { usage >&2; exit 3; }
  if [ -f "$DIR/ca.pem" ]; then
    res=$("$OPENSSL_BIN" verify -CAfile "$DIR/ca.pem" "$LEAF" 2>&1 || true)
    printf '%s\n' "$res"
    printf '%s' "$res" | grep -q ': OK' || { echo "VERIFY FAIL" >&2; exit 1; }
  fi
  sig=$("$OPENSSL_BIN" x509 -in "$LEAF" -noout -text | awk -F': ' '/Signature Algorithm/{print $2; exit}')
  echo "Signature Algorithm: $sig"
  printf '%s' "$sig" | grep -qiE 'mldsa|ml-dsa|rsa|ecdsa' || { echo "unexpected signature algorithm" >&2; exit 1; }
}

cmd_inspect() {
  LEAF=""
  while [ $# -gt 0 ]; do case $1 in -f) LEAF=$2; shift 2;; *) usage >&2; exit 3;; esac; done
  [ -n "$LEAF" ] || { usage >&2; exit 3; }
  "$OPENSSL_BIN" x509 -in "$LEAF" -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm|Subject:|Issuer:' | sort -u
}

case ${1:-} in
  init) shift; cmd_init "$@";;
  issue) shift; cmd_issue "$@";;
  verify) shift; cmd_verify "$@";;
  inspect) shift; cmd_inspect "$@";;
  -h|--help|"") usage; [ $# -eq 0 ] && exit 3 || exit 0;;
  *) usage >&2; exit 3;;
esac
