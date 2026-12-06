#!/bin/sh
# crypto-audit.sh — standalone, read-only cryptographic inventory.
# Portable POSIX sh (dash/busybox sh/FreeBSD+NetBSD base sh). No
# Ansible, Python, or bash required. Emits the same JSON schema
# (subset where tools are absent) as roles/inventory plus a text
# summary. Writes only under the output dir.
#
# Exit codes: 0 = success, 1 = usage error. Missing tools never
# cause non-zero exit.
#
# Usage: crypto-audit.sh [-o DIR] [-q] [-h]

set -u

OUT_DIR=${PQC_INVENTORY_DIR:-.}
QUIET=0

usage() {
  cat <<'EOF'
crypto-audit.sh — read-only crypto inventory (NSA CSA PP-26-4956 step 1)
  -o DIR   output directory (default: $PQC_INVENTORY_DIR or ./)
  -q       quiet (suppress text summary to stdout)
  -h       this help
EOF
}

while getopts "o:qh" opt; do
  case $opt in
    o) OUT_DIR=$OPTARG ;;
    q) QUIET=1 ;;
    h) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
  esac
done
shift $((OPTIND - 1))

[ -d "$OUT_DIR" ] || mkdir -p "$OUT_DIR" 2>/dev/null || {
  echo "error: cannot create $OUT_DIR" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }
is_root() { [ "$(id -u 2>/dev/null || echo 1)" = "0" ]; }

HOST=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)
TS=$(date +%s 2>/dev/null || echo 0)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "$TS")

# --- OS detection --------------------------------------------------------
OS_ID=unknown; OS_VER=unknown; OS_FAMILY=unknown
if [ -r /etc/os-release ]; then
  OS_ID=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | head -1 | tr -d '"')
  OS_VER=$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | head -1 | tr -d '"')
  OS_FAMILY=linux
else
  case "$(uname -s 2>/dev/null)" in
    FreeBSD) OS_ID=freebsd; OS_VER=$(freebsd-version 2>/dev/null | cut -d- -f1 || uname -r); OS_FAMILY=freebsd ;;
    NetBSD)  OS_ID=netbsd;  OS_VER=$(uname -r 2>/dev/null); OS_FAMILY=netbsd ;;
    *)       OS_ID=$(uname -s 2>/dev/null || echo unknown); OS_VER=$(uname -r 2>/dev/null || echo unknown) ;;
  esac
fi
KERNEL=$(uname -r 2>/dev/null || echo unknown)
FIPS=0
[ -r /proc/sys/crypto/fips_enabled ] && FIPS=$(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo 0)

PKG_MGR=none
for m in dpkg-query rpm zypper pkg pkg_info pkgin; do
  have "$m" && { PKG_MGR=$m; break; }
done

PRIV=1
is_root || PRIV=0
if [ "$PRIV" = 0 ]; then
  echo "notice: running unprivileged — skipping root-only checks (sshd -T, some cert paths)" >&2
fi

# --- helpers -------------------------------------------------------------
JSON_FINDINGS=""

jesc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

add_finding() {
  # add_finding domain component version classification rationale status details
  d=$1; c=$2; v=$3; cl=$4; r=$5; st=$6; det=$7
  [ -n "$JSON_FINDINGS" ] && JSON_FINDINGS="$JSON_FINDINGS,"
  JSON_FINDINGS="$JSON_FINDINGS{\"domain\":\"$(jesc "$d")\",\"component\":\"$(jesc "$c")\",\"version\":\"$(jesc "$v")\",\"status\":\"$(jesc "$st")\",\"classification\":\"$(jesc "$cl")\",\"rationale\":\"$(jesc "$r")\",\"flags\":{\"internet_facing\":false,\"long_lived\":false,\"mission_critical\":false},\"priority\":\"low\",\"details\":$(printf '%s' "$det" | grep -q '^{' && printf '%s' "$det" || printf '"%s"' "$(jesc "$det")")}"
}

probe() { # probe name cmd...  -> prints stdout or nothing
  name=$1; shift
  if have "$1" 2>/dev/null || [ -x "$1" ]; then
    "$@" 2>/dev/null | head -3
  fi
}

# --- component versions --------------------------------------------------
OSSL_VER=""
if have openssl; then
  OSSL_VER=$(openssl version 2>/dev/null | sed -n 's/^OpenSSL \([0-9.]*\).*/\1/p')
  [ -z "$OSSL_VER" ] && OSSL_VER=$(openssl version 2>/dev/null | awk '{print $2}')
  majmin=$(printf '%s' "$OSSL_VER" | cut -d. -f1,2)
  case "$majmin" in
    3.[5-9]*|3.[5-9]|[4-9]*) OSSL_CLASS=hybrid_capable ;;
    3.*) OSSL_CLASS=classical_only ;;
    *) OSSL_CLASS=classical_only ;;
  esac
  add_finding package openssl "$OSSL_VER" "$OSSL_CLASS" \
    "OpenSSL $OSSL_VER (>=3.5 => native ML-KEM/ML-DSA; 3.0-3.4 => oqsprovider path only)" \
    detected "$(openssl version -a 2>/dev/null | head -1)"
else
  add_finding package openssl "" unknown "openssl not found" not_detected ""
fi

SSH_VER=""
if have ssh; then
  SSH_VER=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9.]*\).*/\1/p' | head -1)
  case "$SSH_VER" in
    '' ) SSH_CLASS=unknown ;;
    9.[9-9]*|1[0-9]*) SSH_CLASS=hybrid_capable ;;
    9.*|8.[5-9]*) SSH_CLASS=hybrid_capable ;;
    *) SSH_CLASS=classical_only ;;
  esac
  add_finding package openssh "$SSH_VER" "$SSH_CLASS" \
    "OpenSSH $SSH_VER (>=9.9 mlkem768x25519; >=9.0 sntrup761 default)" detected ""
else
  add_finding package openssh "" unknown "ssh client not found" not_detected ""
fi

for spec in "gnutls-cli gnutls" "swanctl strongswan" "wg wireguard" "rp rosenpass" "gpg gnupg" "sq sequoia-sq" "racoon racoon"; do
  set -- $spec; b=$1; n=$2
  if have "$b" || [ -x "/usr/sbin/$b" ]; then
    out=$( { "$b" --version 2>/dev/null || "/usr/sbin/$b" --version 2>/dev/null || echo present; } | head -1 )
    cls=unknown; [ "$n" = racoon ] && cls=quantum_vulnerable
    add_finding package "$n" "$out" "$cls" "component detected" detected "$out"
  else
    add_finding package "$n" "" unknown "not detected" not_detected ""
  fi
done

# --- effective SSH config ------------------------------------------------
SSHD_BIN=""
for c in sshd /usr/sbin/sshd /usr/pkg/sbin/sshd /usr/local/sbin/sshd; do
  [ -x "$c" ] && SSHD_BIN=$c && break
done
if [ -n "$SSHD_BIN" ] && [ "$PRIV" = 1 ]; then
  SSHD_T=$($SSHD_BIN -T 2>/dev/null || true)
  if [ -z "$SSHD_T" ]; then
    SSHD_T=$($SSHD_BIN -T -C user=root,host="$HOST",addr=127.0.0.1 2>/dev/null || true)
  fi
  KEX=$(printf '%s\n' "$SSHD_T" | sed -n 's/^kexalgorithms //p')
  HKA=$(printf '%s\n' "$SSHD_T" | sed -n 's/^hostkeyalgorithms //p')
  case "$KEX" in *mlkem768x25519*|*sntrup761x25519*) KEX_CLASS=hybrid_capable ;;
                  *) KEX_CLASS=classical_only ;;
  esac
  add_finding ssh sshd-effective-config "$SSH_VER" "$KEX_CLASS" \
    "Effective KEX: $KEX" detected "{\"kexalgorithms\":\"$(jesc "$KEX")\",\"hostkeyalgorithms\":\"$(jesc "$HKA")\"}"
elif [ -n "$SSHD_BIN" ]; then
  add_finding ssh sshd-effective-config "$SSH_VER" unknown \
    "sshd -T requires root; skipped (unprivileged run)" not_detected ""
fi

# --- TLS listeners -------------------------------------------------------
LISTEN=""
if have ss; then LISTEN=$(ss -tln 2>/dev/null);
elif have netstat; then LISTEN=$(netstat -an 2>/dev/null | grep -i listen);
elif have lsof; then LISTEN=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null); fi
add_finding tls listener-inventory "" unknown "local listener sweep" \
  "$([ -n "$LISTEN" ] && echo detected || echo not_detected)" \
  "$(printf '%s' "$LISTEN" | grep -E '(:|\.)443|(:|\.)22' | head -10 | tr '\n' ';')"

# --- s_client probes (TLS-ish ports) -------------------------------------
if have openssl; then
  for port in 443 853 8443 993 995 465; do
    out=$(printf '' | openssl s_client -connect 127.0.0.1:$port -tls1_3 -brief 2>/dev/null || true)
    case "$out" in
      *"CONNECTION ESTABLISHED"*|*Negotiated*)
        grp=$(printf '%s' "$out" | grep -iE 'group|temp key|Ciphersuite' | head -3 | tr '\n' ';')
        add_finding tls "s_client-127.0.0.1:$port" "" unknown "$grp" detected "$out" ;;
      *) : ;; # probe_failed recorded implicitly by absence; keep quiet
    esac
  done
fi

# --- pinned-config hazards -----------------------------------------------
HAZARDS=$(grep -rnsE 'ssl_ecdh_curve|tls_eecdh_auto_curves|tls_eecdh_strong_curve|SSLOpenSSLConfCmd|ssl\.openssl\.ssl-conf-cmd|set_ecdh_curve|KexAlgorithms|HostKeyAlgorithms' \
  /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy /etc/lighttpd /etc/postfix /etc/ssh \
  /usr/local/etc/nginx /usr/local/etc/ssh /usr/local/etc/apache24 2>/dev/null || true)
if [ -n "$HAZARDS" ]; then
  HJSON=$(printf '%s\n' "$HAZARDS" | head -50 | sed 's/\\/\\\\/g; s/"/\\"/g' | sed 's/^/"/; s/$/",/' | tr -d '\n' | sed 's/,$//')
  [ -n "$JSON_FINDINGS" ] && JSON_FINDINGS="$JSON_FINDINGS,"
  JSON_FINDINGS="$JSON_FINDINGS{\"domain\":\"hazard\",\"component\":\"pinned-curve-list\",\"version\":\"\",\"status\":\"detected\",\"classification\":\"quantum_vulnerable\",\"rationale\":\"Pinned classical-only curve/KEX list silently disables PQC (digest 7.1)\",\"flags\":{\"internet_facing\":false,\"long_lived\":false,\"mission_critical\":false},\"priority\":\"medium\",\"details\":{\"hits\":[$HJSON]}}"
fi

# --- disk encryption ------------------------------------------------------
DISK=""
have cryptsetup && DISK="$DISK; luks:$(cryptsetup --version 2>/dev/null | head -1)"
have geli && DISK="$DISK; geli:present"
have zfs && DISK="$DISK; zfs:$(zfs get -H -o name,value encryption 2>/dev/null | grep -cv 'off$' | head -1) encrypted datasets"
[ -d /etc/cgd ] && DISK="$DISK; cgd:configured"
add_finding diskenc summary "" symmetric_safe \
  "Disk encryption is symmetric-only; no PQ migration needed" \
  "$([ -n "$DISK" ] && echo detected || echo not_detected)" "$DISK"

# --- racoon explicit check ------------------------------------------------
if have racoon || [ -x /usr/sbin/racoon ]; then
  add_finding ipsec racoon "" quantum_vulnerable \
    "Abandoned IKEv1 daemon (upstream dead since 2014) — containment/replacement only" detected ""
fi

# --- JSON + summary -------------------------------------------------------
NF=$(printf '%s' "$JSON_FINDINGS" | tr ',' '\n' | grep -c '"domain"' || echo 0)
QVF=$(printf '%s' "$JSON_FINDINGS" | grep -o 'quantum_vulnerable' | wc -l | tr -d ' ')

JSON_FILE="$OUT_DIR/crypto-audit-$HOST-$TS.json"
TXT_FILE="$OUT_DIR/crypto-audit-$HOST-$TS.txt"

cat > "$JSON_FILE" <<EOF
{
  "schema_version": "1.0",
  "host": "$(jesc "$HOST")",
  "generated_at": "$NOW",
  "os": {
    "distribution": "$(jesc "$OS_ID")",
    "distribution_version": "$(jesc "$OS_VER")",
    "distribution_major_version": "$(jesc "${OS_VER%%.*}")",
    "os_family": "$(jesc "$OS_FAMILY")",
    "kernel": "$(jesc "$KERNEL")",
    "fips_enabled": $([ "$FIPS" = "1" ] && echo true || echo false)
  },
  "context": {
    "advisory": "NSA CSA PP-26-4956 action 1",
    "tool": "crypto-audit.sh (standalone POSIX sh, subset of roles/inventory)"
  },
  "findings": [$JSON_FINDINGS],
  "summary": {"findings_count": $NF, "quantum_vulnerable_count": $QVF}
}
EOF

{
  echo "Crypto audit — $HOST  ($NOW)"
  echo "OS: $OS_ID $OS_VER ($OS_FAMILY)  kernel $KERNEL  fips=$FIPS  pkgmgr=$PKG_MGR"
  echo "Findings: $NF total, $QVF quantum_vulnerable"
  echo "JSON: $JSON_FILE"
  [ "$PRIV" = 0 ] && echo "NOTE: unprivileged run — root-only checks skipped"
} > "$TXT_FILE"

if [ "$QUIET" = 0 ]; then cat "$TXT_FILE"; fi
exit 0
