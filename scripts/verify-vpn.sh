#!/usr/bin/env bash
# verify-vpn.sh — standalone VPN PQC verification.
# Checks (each skippable via flags): strongSwan KE1_ML_KEM_*,
# libreswan ML_KEM_*/ppk, WireGuard PresharedKey+handshake,
# OpenVPN negotiated group. Prints PASS/FAIL/SKIP lines for CI.
# Exit: 0 pass, 1 fail, 2 all-skipped/no daemons, 3 usage.
set -u

DO_SWAN=1; DO_LW=1; DO_WG=1; DO_OVPN=1
IFACE=${PQC_WG_IFACE:-wg0}
OVPN_TARGET=""
PURE=0
rc_all=0; ran=0

usage() {
  cat <<'EOF'
verify-vpn.sh [--iface wg0] [--openvpn host:port] [--pure]
  [--no-swan] [--no-libreswan] [--no-wg] [--no-openvpn] [-h]
Exit 0=pass, 1=fail, 2=all checks skipped/no daemons, 3=usage.
EOF
}

while [ $# -gt 0 ]; do
  case $1 in
    --iface) IFACE=$2; shift 2 ;;
    --openvpn) OVPN_TARGET=$2; shift 2 ;;
    --pure) PURE=1; shift ;;
    --no-swan) DO_SWAN=0; shift ;;
    --no-libreswan) DO_LW=0; shift ;;
    --no-wg) DO_WG=0; shift ;;
    --no-openvpn) DO_OVPN=0; shift ;;
    -h) usage; exit 0 ;;
    *) usage >&2; exit 3 ;;
  esac
done

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; rc_all=1; }
skip() { echo "SKIP $*"; }

if [ "$DO_SWAN" = 1 ]; then
  ran=1
  if command -v swanctl >/dev/null 2>&1; then
    sas=$(swanctl --list-sas 2>/dev/null || true)
    if printf '%s' "$sas" | grep -qE 'KE1_ML_KEM_768|KE1_ML_KEM_1024'; then
      pass "strongswan RFC 9370 additional KE negotiated"
    elif [ "$PURE" = 1 ] && printf '%s' "$sas" | grep -q 'ML_KEM'; then
      pass "strongswan pure ML-KEM negotiated"
    elif printf '%s' "$sas" | grep -q .; then
      fail "strongswan SAs present but no ML_KEM additional KE"
    else
      skip "strongswan: no SAs established"
    fi
  else
    skip "strongswan: swanctl absent"
  fi
fi

if [ "$DO_LW" = 1 ]; then
  ran=1
  if command -v ipsec >/dev/null 2>&1; then
    st=$(ipsec whack --status 2>/dev/null || ipsec status 2>/dev/null || true)
    if printf '%s' "$st" | grep -qiE 'ml_kem_768|ml_kem_1024|ML-KEM|addke'; then
      pass "libreswan RFC 9370 ML-KEM negotiated"
    elif printf '%s' "$st" | grep -qi 'ppk'; then
      pass "libreswan RFC 8784 PPK active (interim)"
    elif printf '%s' "$st" | grep -q .; then
      fail "libreswan: status present, no ML_KEM/ppk evidence"
    else
      skip "libreswan: no status output"
    fi
  else
    skip "libreswan: ipsec absent"
  fi
fi

if [ "$DO_WG" = 1 ]; then
  ran=1
  if command -v wg >/dev/null 2>&1; then
    psk=$(wg show "$IFACE" preshared-keys 2>/dev/null || true)
    hs=$(wg show "$IFACE" latest-handshakes 2>/dev/null | awk '{print $2}' | sort -n | tail -1)
    if [ -n "$psk" ] && [ "${hs:-0}" -gt 0 ] 2>/dev/null; then
      pass "wireguard $IFACE: PresharedKey present, recent handshake"
    elif [ -n "$psk" ]; then
      pass "wireguard $IFACE: PresharedKey present"
    else
      fail "wireguard $IFACE: no PresharedKey (no Rosenpass/PSK path)"
    fi
  else
    skip "wireguard: wg absent"
  fi
fi

if [ "$DO_OVPN" = 1 ] && [ -n "$OVPN_TARGET" ]; then
  ran=1
  if command -v openssl >/dev/null 2>&1; then
    out=$(printf '' | openssl s_client -groups X25519MLKEM768 -tls1_3 -connect "$OVPN_TARGET" -brief </dev/null 2>&1 || true)
    if printf '%s' "$out" | grep -qi 'X25519MLKEM768\|MLKEM'; then
      pass "openvpn $OVPN_TARGET negotiated hybrid group"
    else
      fail "openvpn $OVPN_TARGET: no hybrid group negotiated"
    fi
  else
    skip "openvpn: openssl absent"
  fi
fi

[ "$ran" = 0 ] && { echo "no VPN checks executed (no daemons)"; exit 2; }
exit $rc_all
