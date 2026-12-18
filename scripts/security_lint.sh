#!/usr/bin/env bash
# security_lint.sh — security hygiene checks that are machine-greppable.
#
# Complements scripts/ct_lint.sh (constant-time invariants). This script checks
# the rules that do not need a toolchain:
#
#   1. Randomness: the cryptographic modules must not use a non-cryptographic
#      RNG (`std.Random` helpers such as DefaultPrng / Xoshiro / Wyhash, or the
#      legacy `std.rand`), and `std.Io.random` may only be called from
#      `src/random.zig` — the single CSPRNG choke point — so that every random
#      byte the library produces comes from the system entropy source.
#   2. No debug output in library modules: `std.debug.print` / `std.log` inside
#      the cryptographic modules can leak key material into logs. (The `gm`
#      demo CLI in `src/main.zig` and tests are exempt.)
#   3. `secure.zero` / `zeroize` must still exist and be used by `deinit`-style
#      functions that drop key material (guards against a refactor silently
#      deleting the wipe).
#
# Usage: scripts/security_lint.sh [repo-root]
# Exit code: 0 if every check passes, 1 otherwise.

set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$root"

failures=0

fail() {
  echo "security_lint: $1" >&2
  failures=$((failures + 1))
}

# Print the non-comment, non-test part of a file.
code_lines() {
  awk '
    /^test "/ { exit }               # inline tests start here
    /^[[:space:]]*\/\// { next }     # line comments
    /^[[:space:]]*$/ { next }
    { print FILENAME ":" FNR ": " $0 }
  ' "$1"
}

crypto_files=(
  src/sm2/scalar.zig
  src/sm2/signature.zig
  src/sm2/encryption.zig
  src/sm2/key_exchange.zig
  src/sm2/keypair.zig
  src/sm2/group.zig
  src/sm2/utils.zig
  src/sm3.zig
  src/sm4.zig
  src/sm9/bn.zig
  src/sm9/hash.zig
  src/sm9/pairing_bn.zig
  src/sm9/standard.zig
  src/zuc.zig
  src/secure.zig
)

# --- 1. randomness ----------------------------------------------------------
rng_pattern='std\.Random|DefaultPrng|Xoshiro|Wyhash|std\.crypto\.random'

for f in "${crypto_files[@]}"; do
  if [[ ! -f "$f" ]]; then
    fail "missing module $f"
    continue
  fi
  hits="$(code_lines "$f" | grep -E "$rng_pattern" || true)"
  if [[ -n "$hits" ]]; then
    fail "$f uses a non-cryptographic RNG (use random.bytes / std.Io.random):"
    echo "$hits" >&2
  fi
done

# std.Io.random is the single entropy choke point.
io_random_users="$(grep -rln 'std\.Io\.random' src --include=*.zig | grep -v '^src/test/' | grep -v '^src/bench' | sort)"
if [[ "$io_random_users" != "src/random.zig" ]]; then
  fail "std.Io.random must only be called from src/random.zig, found in: $(echo $io_random_users | tr '\n' ' ')"
fi

# The crypto modules must obtain randomness through random.zig.
# Note: capture the matches instead of `| grep -q`. `grep -q` exits as soon as
# it finds a match, which kills the upstream awk with SIGPIPE; under
# `set -o pipefail` that non-zero status is the pipeline's status, so the check
# fails on exactly the case it is supposed to accept (seen on the Linux CI
# runner, which pipes more than one buffer's worth before grep stops reading).
scalar_rand_lines="$(code_lines src/sm2/scalar.zig | grep 'random\.zig' || true)"
if [[ -z "$scalar_rand_lines" ]]; then
  fail "src/sm2/scalar.zig no longer routes randomness through src/random.zig"
fi

# --- 2. no debug output in library modules ----------------------------------
for f in "${crypto_files[@]}"; do
  [[ -f "$f" ]] || continue
  hits="$(code_lines "$f" | grep -E 'std\.debug\.print|std\.log\.|const print = ' || true)"
  if [[ -n "$hits" ]]; then
    fail "$f writes diagnostics from library code (may leak key material):"
    echo "$hits" >&2
  fi
done

# --- 3. the wipe helpers are still wired up ---------------------------------
if [[ ! -f src/secure.zig ]]; then
  fail "src/secure.zig is missing"
else
  for helper in 'pub fn zero(' 'pub fn zeroValue(' 'pub fn constantTimeEqual(' 'pub fn isAllZero('; do
    if ! grep -qF "$helper" src/secure.zig; then
      fail "src/secure.zig no longer defines \`$helper\`"
    fi
  done
fi

# Key pairs / key exchange results must keep their zeroize/deinit entry points.
require_fn() {
  local file="$1" pattern="$2" why="$3"
  if ! grep -Eq "$pattern" "$file"; then
    fail "$file no longer has $why (expected /$pattern/)"
  fi
}

require_fn src/sm2/keypair.zig 'pub fn zeroize\(' 'KeyPair.zeroize'
require_fn src/sm2/key_exchange.zig 'pub fn deinit\(' 'KeyExchangeContext.deinit'
require_fn src/sm2/key_exchange.zig 'pub fn deinit\(' 'KeyExchangeResult.deinit'
require_fn src/zuc.zig 'pub fn zeroize\(' 'ZUC.zeroize'

if [[ "$failures" -ne 0 ]]; then
  echo "security_lint: $failures check(s) failed" >&2
  exit 1
fi

echo "security_lint: OK (randomness and secret-handling invariants hold)"
