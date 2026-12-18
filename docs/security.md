# Security Notes

This document describes the security properties the project currently attempts
to provide, and the properties it does **not** provide. It is not a security
audit or a certification statement.

## Status

- The library is a work-in-progress implementation. It has not been
  independently audited.
- Do not use it to protect production secrets without a separate security
  review.
- Passing tests demonstrate expected behavior on the covered cases; they do not
  prove correctness, side-channel resistance, or standards conformance.

## Secure memory clearing

`gmlib.secure` provides volatile-write helpers for clearing secret material:

- `secure.zero(bytes)` clears a mutable byte slice.
- `secure.zeroValue(T, &value)` clears a fixed-size value.
- `secure.zeroSlice(T, slice)` clears a slice of fixed-size elements.

The following paths clear secrets they own or copy:

| Component | Cleared material |
|---|---|
| SM2 `KeyPair` | private key (`KeyPair.zeroize` / `KeyPair.deinit`) |
| SM2 signature | private-key copy, nonce, and intermediate scalars |
| SM2 encryption/decryption | nonce, shared-point coordinates, KDF output, and plaintext on authentication failure |
| SM2 key exchange | long-term/ephemeral private keys (`KeyExchangeContext.deinit`), shared point, KDF input/output, and returned shared-key buffer |
| SM4 | expanded round keys (`SM4.zeroize`) |
| ZUC | LFSR and register state, AEAD key/IV (`ZUC.zeroize`, `ZUC_AEAD.zeroize`) |
| SM9 key extraction | `H1` output and intermediate exponents; user private-key structs expose `zeroize` |
| SM3 HMAC | key-derived pads, inner/outer hash state, inner digest (`sm3.hmac`) |
| SM3 CMAC | key block, subkeys `K1`/`K2`, chaining state (`CMAC.zeroize`), intermediate blocks |
| SM3 HKDF / PBKDF2 | PRK, per-block `T(i)` buffers, the derived key on error (`errdefer`) and the HMAC pads |
| SM3 XOF | message digest, block buffer and hash state (`Xof.zeroize`) |
| SM4 CMAC / CCM / CFB / OFB | intermediate keystream blocks |
| ZUC-128 AEAD | encryption/MAC/decryption `ZUC` states (`ZUC_AEAD.seal`/`open`), EEA3 state |

Caller-owned plaintext and caller copies of private keys are not automatically
cleared. Call `zeroize`/`deinit` on objects that hold real secrets before
discarding them.

### Allocator-backed buffer audit

Every `allocator.free` site in the library was reviewed for secret material:

| Site | Buffer | Secret? | Handling |
|---|---|---|---|
| `sm2/utils.zig` `kdf` | output key stream | yes | `errdefer` zeroes before freeing; callers clear the returned buffer |
| `sm2/encryption.zig` `encrypt` | `t` (KDF stream) | yes | `defer` zeroes then frees |
| `sm2/encryption.zig` `decrypt` | `t`, `message` (plaintext) | yes | `t` zeroed via `defer`; `message` zeroed by `errdefer` on the `InvalidMac`/all-zero paths |
| `sm2/encryption.zig` `Ciphertext.deinit` | `c2` (ciphertext) | no | plain free, documented on the type |
| `sm2/key_exchange.zig` | `derived_key`, `shared_key` | yes | zeroed (including `errdefer`); `KeyExchangeResult.deinit` zeroes the shared key |
| `sm2/utils.zig` `encodeSignatureDER` | DER buffer, `r`/`s` copies | no | plain free; signatures are public |
| `sm2/keys.zig` `encodePrivateKeyDer/Pem` | PKCS#8 DER/PEM buffer | yes | `defer` zeroes then frees; `DecodedPrivateKey.deinit` clears the private key |
| `sm2/x509.zig` signing | DER signature buffer | no | signatures are public |
| `sm4.zig` `SM4_KW.unwrap` | output buffer | yes | zeroed when the RFC 3394 integrity check fails |
| `sm9/standard.zig` `freeZeroed` | `kdf_input`, KDF output `k`, `C2`/plaintext, key-agreement `z` | yes | always zero-then-free |
| `sm9/hash.zig` `kdf` | output key stream | yes | zeroed on `errdefer` and when the all-zero check rejects the output |
| `src/main.zig` `freeSensitive` | decrypted plaintext, derived keys | yes | zero then free (demo only) |
| `src/bench/sm2.zig` `benchSm2Decrypt*` | decrypted plaintext | yes | `secure.zero` then free |

The remaining `allocator.free` calls in `src/` free ciphertexts, DER encodings,
argument strings and other public data.

### Failure paths that clear output

- `SM4_KW.unwrap` compares the recovered integrity value in constant time and
  zeroes the caller's plaintext buffer when it does not match.
- `SM2` decryption, `SM4_GCM.decrypt`, `SM4_CCM.decrypt` and
  `ZUC_AEAD.open` leave the output buffer untouched on authentication failure.
- `sm2.x509.Certificate.parse`, `Crl.parse` and `Csr.parse` only report
  `InvalidEncoding`; `verify` returns `false` for a bad signature without
  writing anything.

## Constant-time comparisons

`gmlib.secure.constantTimeEqual` compares equal-length byte strings without
branching on their contents. It is used for:

- SM2 signature verification (`R == r`).
- SM4-GCM tag verification.
- SM9 signature hash verification, encryption `C3` verification, and `GtElement`
  equality used by pairing checks.
- ZUC 128-EIA3 MAC verification (`ZUC.verifyMAC`, `verifyMACWithKey`) and the
  ZUC-AEAD tag check (`ZUC_AEAD.open`).

`gmlib.secure.isAllZero` scans an entire slice without early exit. The KDF
"all-zero output" checks in `src/sm2/encryption.zig` and `src/sm9/hash.zig`
use it instead of a short-circuiting loop, so the number of bytes inspected
never depends on where the first non-zero byte is.

### SM9 secret-scalar paths

The scalar multiplications that consume private keys, nonces, or extracted
keys run a fixed 256-iteration ladder and choose the result with a bit mask
instead of a branch, so control flow does not depend on the scalar bits:

| Operation | Used by |
|---|---|
| `bn.g1Mul` | SM9 signature nonce `l`, encryption nonce `r`, extracted signing/key-exchange keys, master key pair generation |
| `bn.g2Mul` | master key pair generation, `G2` key extraction |
| `bn.pow`, `pairing_bn.f12Pow` | fixed 256-bit exponent scan for Fermat inversion and for the `r`/`h` exponents of the verify/encrypt pairing values |

Covered by `test "scalar multiplication handles edge and split scalars"` and
`test "pow agrees with inv for a fixed exponent path"` in `src/sm9/bn.zig`,
which check that the masked ladder still computes `0*P`, `1*P`, and
`(a+b)*P = a*P + b*P` on both `G1` and `G2`.

### Branches that may still depend on secrets

These are known and accepted for now; each derives its condition from operand
values rather than a bit of a secret scalar, and none is verified by a tool
beyond the `scripts/ct_lint.sh` regression checks listed above:

- `bn.montMul` — carry propagation loops and the final conditional subtraction.
- `bn.add` / `bn.sub` — modular reduction decision.
- `bn.inv` — binary extended Euclidean algorithm, iteration count depends on
  the input (used for Jacobian `Z` normalisation and `C1` decompression).
- `g1JacAddAffine` / `g2JacAddAffine` / `g1JacDouble` / `g2JacDouble` —
  point-at-infinity and doubling cases of the running ladder value.

Branches on public data are allowed and intentional: `Fe`/`Scalar` zero tests,
DER and point-format parsing, SM9 `verify` range checks (`h == 0 or h >= N`,
`g1OnCurve(S)`), the "nonce must be non-zero" retry conditions of sign and
encrypt, and all pairing-precomputation table lookups keyed by public scalars.

### Automated check in CI

Two source-level lints run in CI on every push:

- `scripts/ct_lint.sh` — the constant-time invariants listed below. It is a
  deterministic stand-in for ct-verif (which needs an F* toolchain that is not
  available here).
- `scripts/security_lint.sh` — randomness and secret-handling invariants: the
  cryptographic modules may not use a non-cryptographic RNG (`std.Random`,
  DefaultPrng, Xoshiro, Wyhash), `std.Io.random` may only be called from
  `src/random.zig` (the single entropy choke point), library modules may not
  print debug output, and the `secure.zero` / `zeroize` / `deinit` entry points
  must stay wired up.

`scripts/ct_lint.sh` fails the build when:

- a variable-time comparison (`std.mem.eql`, `mem.allEqual`, `== received_mac`,
  ...) reappears in a module that makes authentication decisions;
- one of the authentication checks (`sm2.signature.verify`,
  `sm2.encryption.decrypt`, `sm2.key_exchange.verifyKeyConfirmation`,
  `sm4.SM4_GCM.decrypt`, `sm9.standard.verifyWithPrecomputed` (the comparison
  both `verify` and `verifyBatch` go through), `sm9.standard.decrypt`,
  `sm9.hash.kdf`, `zuc.ZUC.verifyMAC`/`ZUC_AEAD.open`) stops routing through
  `secure.constantTimeEqual`, `std.crypto.timing_safe.eql` or
  `secure.isAllZero`;
- `secure.constantTimeEqual` / `secure.isAllZero` grow an early exit
  (a `break`/`continue` or an extra `return`);
- `sm9.bn.g1Mul` / `g2Mul` stop using the masked select helper or branch on
  the scalar.

`test "Constant-time properties"` in `src/test/secure_test.zig` complements the
lint: it checks that `constantTimeEqual` detects a mismatch at every one of the
32 positions and compares best-of-batch timings of mismatches at byte 0 and
byte 31 (and of `isAllZero` with the first vs. the last byte set). The timing
bound is deliberately loose because the test runs in debug mode on shared
machines.

Tracked as Phase 1 of [ROADMAP.md](../ROADMAP.md) (constant-time
verification), with the per-release detail in CHANGELOG.md.

## Previously reported gap (fixed)

An earlier revision of SM9 signature verification accepted a signature when
**either** the pairing check or the hash check succeeded, which made
forgery trivial. `sm9.standard.verify` now computes the single pairing value
`w = e(S, P)·e(P1, Ppub)^h` and accepts only when `h` equals
`H2(M || w)` under `timing_safe.eql`. There is no second acceptance path.

## Randomness

Random scalars come from `std.Io.random` on native targets and from the Web
Crypto API in the freestanding WASM build. Applications remain responsible for
the quality of the host entropy source.

## Reporting

Do not open a public issue for a suspected vulnerability. Contact the
maintainers privately first. A formal `SECURITY.md` disclosure policy is still
on the roadmap.

## SM9 correctness status

The SM9 implementation is now the standard BN254 implementation only; the old
simplified curve/pairing/sign/encrypt code has been removed.

- H1: `SM3(0x01 || ID || hid || ct)`, 40-byte reduction to `[1, N-1]`.
- H2: `SM3(0x02 || Z || ct)`, 40-byte reduction to `[1, N-1]`.
- KDF: `SM3(Z || ct)` blocks.
- Pairing: R-ate on BN254, checked against `gmalg` and for bilinearity.
- Signature, encryption/decryption, key extraction, and key agreement are
  implemented in `src/sm9/standard.zig`.

Signature, user signing key, encryption `C1`/`C2`, and the GmSSL-style
HMAC-SM3 `C3` are checked against external vectors in
`src/test/sm9_standard_test.zig`. Broader interop testing with the local
GmSSL CLI and more boundary vectors remain open.
