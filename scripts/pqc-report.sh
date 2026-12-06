#!/bin/sh
# pqc-report.sh — POSIX-sh standalone PQC readiness reporter.
# Runs on FreeBSD/NetBSD base sh and Linux dash/bash — NO bashisms.
# Emits the same pqc-readiness JSON schema as roles/verify.
# Exit: 0 pq-ready/hybrid-clean, 1 classical found (only with
# --fail-on-classical), 2 usage/environment error.
set -u

OUT=""; MARKDOWN=0; FAIL_ON_CLASSICAL=0
TLS_ENDPOINTS=""
SSH_TARGET=localhost; SSH_PORT=22

usage() {
  cat <<'EOF'
pqc-report.sh [--tls host:port,...] [--ssh host[:port]] [--out FILE]
              [--markdown] [--fail-on-classical] [-h]
Prints pqc-readiness JSON to stdout (or --out). Exit 0=clean,
1=classical found (with --fail-on-classical), 2=usage/env error.
EOF
}

while [ $# -gt 0 ]; do
  case $1 in
    --tls) TLS_ENDPOINTS=$2; shift 2 ;;
    --ssh) SSH_TARGET=${2%%:*}; SSH_PORT=${2##*:}; [ "$SSH_PORT" = "$2" ] && SSH_PORT=22; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --markdown) MARKDOWN=1; shift ;;
    --fail-on-classical) FAIL_ON_CLASSICAL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/\\t/g' | tr '\n' ' '; }
jstr() { printf '"%s"' "$(json_escape "$1")"; }

OSSL_VER=$(openssl version 2>/dev/null | awk '{print $2}')
OSSL_MAJ=$(printf '%s' "$OSSL_VER" | cut -d. -f1-2)
SSH_VER=$(ssh -V 2>&1 | sed -n 's/.*OpenSSH_\([0-9.p]*\).*/\1/p')
ge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$2" ]; }

SURFACES=""
add_surface() { # name category algorithm class nist non_nist evidence floor remediation
  [ -n "$SURFACES" ] && SURFACES="$SURFACES,"
  SURFACES="$SURFACES{\"name\":$(jstr "$1"),\"category\":$(jstr "$2"),\"algorithm\":$(jstr "$3"),\"classification\":$(jstr "$4"),\"nistQuantumSecurityLevel\":$5,\"non_nist\":$6,\"evidence\":$(jstr "$7"),\"floor_met\":$8,\"remediation\":$(jstr "$9")}"
}

CLASS_UNMEASURED=unmeasured

# --- TLS endpoints ----------------------------------------------------
if [ -z "$TLS_ENDPOINTS" ]; then
  TLS_ENDPOINTS=$( (ss -tln 2>/dev/null || netstat -tln 2>/dev/null) | \
    grep -oE ':[0-9]+' | tr -d ':' | sort -un | \
    grep -E '^(443|465|587|636|993|995|8443)$' | \
    sed 's/^/localhost:/' | tr '\n' ',' )
fi
GROUP=X25519MLKEM768
openssl list -providers 2>/dev/null | grep -qi oqsprovider && \
  ! ge "$OSSL_MAJ" "3.5" && GROUP=x25519_mlkem768

IFS=','
for ep in $TLS_ENDPOINTS; do
  [ -z "$ep" ] && continue
  ST=""; [ "${ep##*:}" = "587" ] && ST="-starttls smtp"
  out=$(printf '' | openssl s_client -groups "$GROUP" -tls1_3 \
    -servername "${ep%%:*}" -connect "$ep" $ST -brief </dev/null 2>&1 | head -20)
  grp=$(printf '%s' "$out" | sed -n 's/.*Negotiated TLS1.3 group: *\([A-Za-z0-9_]*\).*/\1/p;
    s/.*Server Temp Key: *\([A-Za-z0-9_]*\).*/\1/p' | head -1)
  low=$(printf '%s' "$grp" | tr 'A-Z' 'a-z')
  if [ -z "$out" ] || printf '%s' "$out" | grep -qiE 'unable to set group|cannot be set|invalid argument|no groups|refused|timed out|unexpected'; then
    cls=$CLASS_UNMEASURED; nist=0; floor=false; rem="unreachable or local client lacks ML-KEM groups"
  elif printf '%s' "$low" | grep -qE 'mlkem768|mlkem1024|ml-kem' && printf '%s' "$low" | grep -qE 'x25519|p256|p384|x448|secp'; then
    cls=hybrid; floor=true; rem=""
    case $low in *1024*) nist=256;; *768*) nist=192;; *) nist=128;; esac
  elif printf '%s' "$low" | grep -qE '^mlkem[0-9]+$|^ml-kem'; then
    cls=pq-ready; floor=true; rem=""
    case $low in *1024*) nist=256;; *768*) nist=192;; *) nist=128;; esac
  else
    cls=classical-only; nist=0; floor=false; rem="enable hybrid TLS group (roles/tls)"
  fi
  add_surface "$ep" tls "$grp" "$cls" "$nist" false "$out" "$floor" "$rem"
done
unset IFS

# --- SSH ---------------------------------------------------------------
caps=$(ssh -Q kex 2>/dev/null || true)
eff=$(sshd -T -C user=root,host=x,addr=1.2.3.4 2>/dev/null | grep -i '^kexalgorithms' || true)
neg=""
SSH_MAJOR=$(printf '%s' "$SSH_VER" | cut -d. -f1)
if [ -n "$SSH_MAJOR" ] && [ "$SSH_MAJOR" -ge 9 ] 2>/dev/null && \
   ge "$(printf '%s' "$SSH_VER" | sed 's/p.*//')" "9.9"; then
  neg=$(ssh -v -oKexAlgorithms=mlkem768x25519-sha256 \
        -oStrictHostKeyChecking=accept-new -oConnectTimeout=5 -oBatchMode=yes \
        -p "$SSH_PORT" "$SSH_TARGET" true 2>&1 | \
        grep -iE 'kex: algorithm|peer server KEXINIT' | head -3 || true)
fi
combo="$neg $eff $caps"
if [ -z "$combo" ] || [ "$combo" = "  " ]; then
  scls=$CLASS_UNMEASURED; snist=0; sfloor=false; srem="no ssh evidence; probe via newer client"
elif printf '%s' "$combo" | grep -q mlkem768x25519; then
  scls=hybrid; snist=192; sfloor=true; srem=""
elif printf '%s' "$combo" | grep -q sntrup761; then
  scls=hybrid; snist=128; sfloor=true; srem=""; SNONNIST=true
else
  scls=classical-only; snist=0; sfloor=false; srem="upgrade OpenSSH >=10.0"
fi
add_surface "ssh:$SSH_TARGET:$SSH_PORT" ssh \
  "$(printf '%s' "$neg" | sed -n 's/.*kex: algorithm: *\([^ ]*\).*/\1/p' | head -1)" \
  "$scls" "$snist" "${SNONNIST:-false}" "$combo" "$sfloor" "$srem"

# --- IPsec --------------------------------------------------------------
sas=""
command -v swanctl >/dev/null 2>&1 && sas=$(swanctl --list-sas 2>/dev/null || true)
if [ -n "$sas" ]; then
  if printf '%s' "$sas" | grep -qE 'KE[0-9]+_ML_KEM'; then
    printf '%s' "$sas" | grep -qiE 'CURVE_25519|ECP|MODP' && icls=hybrid || icls=pq-ready
    inist=192; printf '%s' "$sas" | grep -q ML_KEM_1024 && inist=256
    ifloor=true; irem=""
  else icls=classical-only; inist=0; ifloor=false; irem="RFC 9370 addke proposals (roles/vpn)"; fi
else icls=$CLASS_UNMEASURED; inist=0; ifloor=false; irem="no SAs/daemon absent"; fi
add_surface "ipsec:strongswan" ipsec "" "$icls" "$inist" false "$(printf '%s' "$sas" | head -20)" "$ifloor" "$irem"

# --- WireGuard -----------------------------------------------------------
wgout=""
command -v wg >/dev/null 2>&1 && \
  wgout=$(for i in $(wg show interfaces 2>/dev/null); do wg show "$i" preshared-keys 2>/dev/null; done)
if [ -z "$wgout" ]; then wcls=$CLASS_UNMEASURED; wnist=0; wfloor=false; wrem="no wg iface/psk evidence";
elif printf '%s' "$wgout" | grep -qE '[A-Za-z0-9+/=]{20,}'; then
  wcls=hybrid; wnist=128; wfloor=true; wrem="";
else wcls=classical-only; wnist=0; wfloor=false; wrem="deploy rosenpass/PQ PSK rotation"; fi
add_surface "wireguard" wireguard "preshared-key" "$wcls" "$wnist" false "$wgout" "$wfloor" "$wrem"

# --- Package floors ------------------------------------------------------
if ge "$OSSL_MAJ" "3.5"; then ocls=pq-ready; onist=192; ofloor=true; orem="";
elif openssl list -providers 2>/dev/null | grep -qi oqsprovider; then
  ocls=hybrid; onist=128; ofloor=true; orem="";
else ocls=classical-only; onist=0; ofloor=false; orem="OpenSSL >=3.5 or oqsprovider path"; fi
add_surface "pkg:openssl" packages "openssl $OSSL_VER" "$ocls" "$onist" false "openssl $OSSL_VER" "$ofloor" "$orem"

sv=$(printf '%s' "$SSH_VER" | cut -d. -f1-2)
if ge "$sv" "10.0"; then scls2=pq-ready; sfloor2=true; srem2="";
elif ge "$sv" "9.9"; then scls2=hybrid; sfloor2=true; srem2="";
elif printf '%s' "$caps" | grep -q sntrup761; then scls2=hybrid; sfloor2=true; srem2="";
else scls2=classical-only; sfloor2=false; srem2="OpenSSH >=9.9 (>=10.0 for mlkem default)"; fi
add_surface "pkg:openssh" packages "openssh $SSH_VER" "$scls2" 0 false "openssh $SSH_VER" "$sfloor2" "$srem2"

# --- Summary + overall ----------------------------------------------------
n_pq=$(printf '%s' "$SURFACES" | grep -o 'pq-ready' | wc -l | tr -d ' ')
n_hy=$(printf '%s' "$SURFACES" | grep -o '"classification":"hybrid"' | wc -l | tr -d ' ')
n_cl=$(printf '%s' "$SURFACES" | grep -o 'classical-only' | wc -l | tr -d ' ')
n_co=$(printf '%s' "$SURFACES" | grep -o '"classification":"contained"' | wc -l | tr -d ' ')
n_un=$(printf '%s' "$SURFACES" | grep -o '"classification":"unmeasured"' | wc -l | tr -d ' ')
n_pq=$((n_pq - n_hy))  # 'pq-ready' count excludes hybrid lines pattern overlap
[ "$n_cl" -gt 0 ] && overall=classical-only || \
  { [ "$n_co" -gt 0 ] && overall=contained || \
    { [ "$n_hy" -gt 0 ] && overall=hybrid || \
      { [ "$n_pq" -gt 0 ] && overall=pq-ready || overall=unmeasured; }; }; }

TS=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date +%Y-%m-%dT%H:%M:%SZ)
HOST=$(hostname 2>/dev/null || uname -n)
OS=$( (sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"') || uname -s | tr 'A-Z' 'a-z')

JSON="{\"schema\":\"fluxcapacitor.pqc/pqc-readiness/1\",\"host\":$(jstr "$HOST"),\"timestamp\":$(jstr "$TS"),\"os\":{\"distribution\":$(jstr "$OS"),\"version\":$(jstr "$(uname -r)"),\"family\":$(jstr "$(uname -s)")},\"surfaces\":[$SURFACES],\"summary\":{\"pq-ready\":$n_pq,\"hybrid\":$n_hy,\"classical-only\":$n_cl,\"contained\":$n_co,\"unmeasured\":$n_un},\"overall\":$(jstr "$overall"),\"gates\":{\"fail_on_classical\":$([ "$FAIL_ON_CLASSICAL" = 1 ] && echo true || echo false)}}"

if [ "$MARKDOWN" = 1 ]; then
  { echo "# PQC readiness — $HOST"; echo "- $TS  overall: **$overall**"; echo;
    echo "| Surface | Classification | NIST |"; echo "|---|---|---|"
    printf '%s' "$SURFACES" | tr '}' '\n' | sed -n 's/.*"name":"\([^"]*\)".*"classification":"\([^"]*\)".*"nistQuantumSecurityLevel":\([0-9]*\).*/| \1 | \2 | \3 |/p'
  } | { [ -n "$OUT" ] && cat > "$OUT" || cat; }
else
  printf '%s\n' "$JSON" | { [ -n "$OUT" ] && cat > "$OUT" || cat; }
fi

if [ "$FAIL_ON_CLASSICAL" = 1 ] && { [ "$n_cl" -gt 0 ] || [ "$n_co" -gt 0 ]; }; then exit 1; fi
exit 0
