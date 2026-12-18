#!/usr/bin/env bash
# sm9_gmssl_interop.sh — cross-validate the SM9 implementation against GmSSL.
#
# Both directions are checked:
#   1. GmSSL generates a master key, a user key and a signature; gm-zig
#      verifies the signature.
#   2. gm-zig derives a master key, writes the master public key and a
#      signature in GmSSL's format; `gmssl sm9verify` checks it.
#
# Usage: scripts/sm9_gmssl_interop.sh [path-to-gmssl]
#   default: $GMSSL or $HOME/work/Crypto/GmSSL/build/bin/gmssl
#
# Exit code: 0 when both directions succeed.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
gmssl="${1:-${GMSSL:-$HOME/work/Crypto/GmSSL/build/bin/gmssl}}"

if [[ ! -x "$gmssl" ]]; then
  echo "sm9_gmssl_interop: gmssl not found at $gmssl" >&2
  echo "  build GmSSL or pass its path as the first argument" >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

tool=(zig run --dep gmlib "-Mroot=$root/scripts/sm9_gmssl_interop.zig" "-Mgmlib=$root/src/root.zig" --)

message="$work/message.bin"
printf 'message to be signed' > "$message"

echo "== 1. GmSSL signature -> gm-zig verification"
"$gmssl" sm9setup -alg sm9sign -pass 123456 -out msk.pem -pubout mpk.pem >/dev/null 2>&1
"$gmssl" sm9keygen -alg sm9sign -in msk.pem -inpass 123456 -id Alice -out user.pem -outpass 123456 >/dev/null 2>&1
"$gmssl" sm9sign -key user.pem -pass 123456 -in "$message" -out gmssl.sig >/dev/null 2>&1
(cd "$root" && "${tool[@]}" verify "$work/mpk.pem" "$work/gmssl.sig" Alice "$message")

echo "== 2. gm-zig signature -> GmSSL verification"
(cd "$root" && "${tool[@]}" sign 0123456789ABCDEF0123456789ABCDEF Alice \
    "$message" "$work/zig_mpk.pem" "$work/zig.sig")
"$gmssl" sm9verify -pubmaster "$work/zig_mpk.pem" -id Alice -sig "$work/zig.sig" -in "$message"

echo "SM9 interop with GmSSL: OK"
