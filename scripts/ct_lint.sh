#!/usr/bin/env bash
# ct_lint.sh — source-level constant-time regression check.
#
# ct-verif / valgrind-based tools need an F* or instrumentation toolchain that
# is not available in CI, so this script implements a deterministic subset of
# the same idea: it checks the properties the code relies on for its
# constant-time guarantees and fails if a change breaks them.
#
# Checks
#   1. No variable-time comparisons (std.mem.eql / mem.allEqual / == received)
#      in the modules that make authentication decisions.
#   2. Each authentication check still routes its comparison through the
#      constant-time helper (secure.constantTimeEqual, timing_safe.eql) or the
#      constant-time all-zero scan (secure.isAllZero).
#   3. secure.constantTimeEqual and secure.isAllZero contain no early exit.
#   4. The SM9 secret-scalar ladders (bn.g1Mul / bn.g2Mul) stay branch-free
#      with respect to the scalar and keep using the masked select helper.
#
# Usage: scripts/ct_lint.sh [repo-root]
# Exit code: 0 if every check passes, 1 otherwise.

set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$root"

failures=0

fail() {
  echo "ct_lint: $1" >&2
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

# Print the body of the function whose header line contains `anchor`
# (a literal substring, so no regex escaping is needed).
fn_body() {
  local file="$1" anchor="$2"
  awk -v anchor="$anchor" '
    !in_fn && index($0, anchor) > 0 { in_fn = 1; depth = 0; seen = 0 }
    in_fn {
      print
      depth += gsub(/\{/, "{") - gsub(/\}/, "}")
      if (depth > 0) seen = 1
      if (seen && depth <= 0) in_fn = 0
    }
  ' "$file"
}

# --- 1. no variable-time comparisons in authentication paths ----------------
auth_files=(
  src/sm2/signature.zig
  src/sm2/encryption.zig
  src/sm2/key_exchange.zig
  src/sm4.zig
  src/sm9/standard.zig
  src/zuc.zig
)

for f in "${auth_files[@]}"; do
  if [[ ! -f "$f" ]]; then
    fail "missing authentication module $f"
    continue
  fi
  hits="$(code_lines "$f" | grep -E \
    'std\.mem\.(eql|allEqual|startsWith|endsWith|indexOf)|(^|[^.[:alnum:]_])mem\.(eql|allEqual)\(|(==|!=)[[:space:]]*(received|tag|mac|signature|c3)[[:alnum:]_]*' \
    || true)"
  if [[ -n "$hits" ]]; then
    fail "variable-time comparison in $f (use secure.constantTimeEqual):"
    echo "$hits" >&2
  fi
done

# --- 2. the authentication checks use the constant-time helpers ------------
# fn_uses <file> <header regex> <pattern> <description>
fn_uses() {
  local file="$1" anchor="$2" pattern="$3" what="$4"
  local body
  body="$(fn_body "$file" "$anchor")"
  if [[ -z "$body" ]]; then
    fail "$file: function matching /$anchor/ not found"
    return
  fi
  if ! grep -Eq "$pattern" <<<"$body"; then
    fail "$file: /$anchor/ no longer uses $what"
  fi
}

fn_uses src/sm2/signature.zig     'pub fn verify('                'constantTimeEqual' 'secure.constantTimeEqual'
fn_uses src/sm2/encryption.zig    'pub fn decrypt('               'constantTimeEqual' 'secure.constantTimeEqual'
fn_uses src/sm2/encryption.zig    'pub fn decrypt('               'isAllZero'         'secure.isAllZero'
fn_uses src/sm2/encryption.zig    'pub fn encrypt('               'isAllZero'         'secure.isAllZero'
fn_uses src/sm2/key_exchange.zig  'pub fn verifyKeyConfirmation(' 'constantTimeEqual' 'secure.constantTimeEqual'
fn_uses src/sm4.zig               'pub fn decrypt(self: *const SM4_GCM' 'constantTimeEqual' 'secure.constantTimeEqual'
# The SM9 signature comparison lives in `verifyWithPrecomputed`, which both
# `verify` and `verifyBatch` route through (the batch form shares e(P1, Ppub)).
fn_uses src/sm9/standard.zig      'fn verifyWithPrecomputed('      'timing_safe\.eql'  'std.crypto.timing_safe.eql'
fn_uses src/sm9/standard.zig      'pub fn verify('                 'verifyWithPrecomputed' 'the shared constant-time verifier'
fn_uses src/sm9/standard.zig      'pub fn verifyBatch('            'verifyWithPrecomputed' 'the shared constant-time verifier'
fn_uses src/sm9/standard.zig      'pub fn decrypt('               'timing_safe\.eql'  'std.crypto.timing_safe.eql'
fn_uses src/sm9/hash.zig          'pub fn kdf('                   'isAllZero'         'secure.isAllZero'
fn_uses src/zuc.zig               'pub fn verifyMAC('             'constantTimeEqual' 'secure.constantTimeEqual'
fn_uses src/zuc.zig               'pub fn open('                  'constantTimeEqual' 'secure.constantTimeEqual'

# --- 3. the helpers themselves must not exit early --------------------------
# `expected_returns` is the only allowed number of `return` statements:
# constantTimeEqual may return early on a *length* mismatch (lengths are
# public), everything else must be the single final return.
check_ct_helper() {
  local file="$1" fn="$2" expected_returns="$3"
  local body count
  body="$(fn_body "$file" "pub fn ${fn}(")"
  if [[ -z "$body" ]]; then
    fail "$file: $fn not found"
    return
  fi
  count="$(grep -o 'return' <<<"$body" | wc -l | tr -d ' ')"
  if [[ "$count" -ne "$expected_returns" ]]; then
    fail "$file: $fn has $count return statements (expected $expected_returns: no early exit)"
  fi
  if grep -Eq '(^|[[:space:]])(break|continue)([[:space:]]|$)' <<<"$body"; then
    fail "$file: $fn contains a break/continue (early exit breaks constant time)"
  fi
  if ! grep -Eq '(for|while)[[:space:]]*\(' <<<"$body"; then
    fail "$file: $fn no longer contains a full-scan loop"
  fi
}

# constantTimeEqual: length check + final result.
check_ct_helper src/secure.zig constantTimeEqual 2
# isAllZero: a single final return.
check_ct_helper src/secure.zig isAllZero 1

# --- 4. SM9 secret-scalar ladders stay masked -------------------------------
check_masked_ladder() {
  local file="$1" fn="$2" selector="$3"
  local body
  body="$(fn_body "$file" "pub fn ${fn}(")"
  if [[ -z "$body" ]]; then
    fail "$file: $fn not found (the constant-time ladder moved?)"
    return
  fi
  if grep -Eq '\bif\b' <<<"$body"; then
    fail "$file: $fn contains an if (should select with $selector, not branch)"
  fi
  if ! grep -q "$selector" <<<"$body"; then
    fail "$file: $fn no longer uses $selector"
  fi
}

check_masked_ladder src/sm9/bn.zig g1Mul selectG1Jac
check_masked_ladder src/sm9/bn.zig g2Mul selectG2Jac

if [[ "$failures" -ne 0 ]]; then
  echo "ct_lint: $failures check(s) failed" >&2
  exit 1
fi

echo "ct_lint: OK (constant-time invariants hold)"
