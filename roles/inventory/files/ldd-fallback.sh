#!/bin/sh
# ldd fallback for minimal BSD installs where ldd may be absent:
# resolve a binary's NEEDED shared libraries via objdump/readelf.
# Usage: ldd-fallback.sh /path/to/binary
set -u
bin=${1:-}
[ -n "$bin" ] || { echo "usage: $0 /path/to/binary" >&2; exit 2; }
if command -v ldd >/dev/null 2>&1; then
  ldd "$bin" 2>/dev/null | grep -E 'libssl|libcrypto|libgnutls' || true
elif command -v objdump >/dev/null 2>&1; then
  objdump -p "$bin" 2>/dev/null | grep NEEDED | grep -E 'ssl|crypto|gnutls' || true
elif command -v readelf >/dev/null 2>&1; then
  readelf -d "$bin" 2>/dev/null | grep NEEDED | grep -E 'ssl|crypto|gnutls' || true
else
  echo "no ldd/objdump/readelf available" >&2
  exit 0
fi
