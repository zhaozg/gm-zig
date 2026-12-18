# GM-Zig Roadmap

> A comprehensive implementation of Chinese National Cryptographic Standards (GM/T) in Zig.
>
> **Current Version:** 0.4.0 in development (v0.1.0, v0.2.0, v0.3.0 tagged) | **Zig:** 0.17.x | **Tests:** 390+ passing

---

## 📊 Current State Assessment

### ✅ What Works Well

| Area | Status | Notes |
|------|--------|-------|
| **SM2** | ✅ Complete | Signature, Key Exchange, Encryption, DER encoding |
| **SM3** | ✅ Complete | Hash, HMAC, Streaming, Performance benchmark |
| **SM4** | ✅ Complete | ECB, CBC, CTR, GCM, XTS modes with T-table |
| **SM9** | ✅ Complete | IBE encryption, signature, key agreement, pairing |
| **ZUC** | ✅ Complete | Stream cipher, EEA3, EIA3, ZUC-256 keystream/MAC |
| **Field Arithmetic** | ✅ Complete | Montgomery form, constant-time Field type |
| **WASM Support** | ✅ Complete | `wasm32-freestanding` (exports in `src/wasm.zig`) and `wasm32-wasi` both build in CI; the benchmark harness is skipped for freestanding targets |
| **Test Suite** | ✅ All passing | Comprehensive coverage across all algorithms |
| **CSPRNG** | ✅ Complete | System CSPRNG + WASM Web Crypto API fallback |
| **Benchmarking** | ✅ Complete | Benchmark + performance analysis tools |
| **SM2 Precomputed Hash** | ✅ Complete | Pre-computed hash mode for sign/verify |
| **SM2 KDF** | ✅ Complete | Key derivation function based on SM3 |
| **SM9 Compliance Tests** | ✅ Complete | GM/T 0044-2016 standard compliance tests |
| **Constant-Time Compare** | ✅ Complete | `constantTimeEqual` in SM2 utils |

### ⚠️ Identified Gaps & Risks

| Category | Severity | Issue |
|----------|----------|-------|
| **Security** | 🟡 High | Secure memory zeroing covers the core SM2/SM9 key paths and the allocator-backed buffer audit is done (see `docs/security.md`); long-lived key storage outside those paths still relies on caller `zeroize` |
| **Security** | 🟡 High | Authentication comparisons use constant-time helpers and `scripts/ct_lint.sh` guards them in CI; ct-verif itself is not run (needs an F* toolchain) |
| **Correctness** | 🟡 High | The `sm9.standard` core matches external gmalg vectors; broader GmSSL CLI interop and more boundary vectors remain |
| **Versioning** | 🟢 Medium | `v0.1.0` tagged, `0.2.0` in development; version lives in `build.zig.zon` + `src/version.zig` and is checked against `CHANGELOG.md` in CI |
| **API** | 🟢 Medium | Error taxonomy unified under `GmError` with explicit per-module error sets and documented errors; allocator patterns still differ (owned buffers vs. caller buffers) |
| **Testing** | 🟢 Medium | Property-based tests, `std.testing.fuzz` harnesses, kcov coverage and valgrind leak checks are in CI; no long-running fuzzing campaign, no code-coverage threshold gate |
| **Performance** | 🟢 Medium | No SIMD optimizations, no assembly backends |
| **Compliance** | 🟡 High | No third-party audit, no formal verification |
| **Documentation** | 🟢 Medium | Every public declaration documented (checked by `scripts/doc_lint.py`), `zig build docs` renders the API reference, `docs/` covers architecture, security, performance, standards, interop and quickstart |
| **Standards coverage** | 🟢 Medium | SM3 HMAC/CMAC/HKDF/PBKDF2/XOF, SM4 ECB/CBC/CTR/CFB/OFB/GCM/CCM/XTS/KW/CMAC, SM2 PKCS#8/SPKI/X.509/CRL/PKCS#10, SM9 sign/encrypt/key-agreement/batch-verify; no SM9 certificate standard exists |
| **CI/CD** | 🟢 Medium | Matrix across Linux/macOS/Windows, WASM builds, coverage (kcov), leak check (valgrind), benchmark regression (threshold 1.5x) and three lints; no long-running fuzzing job |
| **Interoperability** | 🟢 Medium | PKI support via `sm2.keys`/`sm2.x509` (OpenSSL-compatible), SM9 cross-validated with the GmSSL CLI; no C FFI or language bindings yet |

---

## 🗺️ Roadmap

### Phase 1: Security Hardening (v0.1.0) — *Critical Foundation*

> **Goal:** Address all critical security issues before any production use.

#### 1.2 Secure Memory Management
- [x] Add `secureZero` for core sensitive data:
  - [x] Private keys (SM2 `KeyPair`, SM9 user keys, SM4/ZUC key schedules, ZUC-AEAD key/IV)
  - [x] Shared secrets (SM2 key exchange)
  - [x] Intermediate computation buffers (SM2 sign/encrypt/decrypt/key exchange, SM9 key extraction)
- [x] Audit remaining `defer allocator.free()` paths for sensitive data leaks
  - [x] SM2 KDF/encrypt/decrypt (`t`, plaintext, `errdefer` paths), key exchange (`derived_key`, `shared_key`)
  - [x] SM9 `freeZeroed` paths (KDF input, key stream, `C2`, key-agreement `z`) and `sm9.hash.kdf`
  - [x] SM3 HMAC pads/digests, ZUC AEAD/EEA3 states, benchmark/demo plaintext buffers
  - [x] Audited as non-secret (plain free, documented): SM2 ciphertext `C2`, DER signature buffers
  - [x] Written up in [docs/security.md](docs/security.md) ("Allocator-backed buffer audit")
- [x] Add `test "Secure memory zeroing"` — verify memory is zeroed after use

#### 1.3 Constant-Time Verification
- [x] Replace authentication-relevant comparisons with constant-time helpers
  - [x] Signature verification (`src/sm2/signature.zig`)
  - [x] MAC verification (`src/sm4` GCM mode)
  - [x] SM9 pairing output, signature hash, and encryption C3 comparisons
- [x] Audit non-authentication comparisons and document which branches are allowed to depend on public data ([docs/security.md](docs/security.md), "Branches that may still depend on secrets")
- [x] Add `ctverif` or similar constant-time analysis to CI — `scripts/ct_lint.sh` runs in CI as a deterministic source-level substitute for ct-verif (ct-verif itself needs an F* toolchain)
- [x] Document which operations are guaranteed constant-time ([docs/security.md](docs/security.md))
- [x] Add `test "Constant-time properties"` — timing-based test for known patterns (`src/test/secure_test.zig`: mismatch at byte 0 vs. byte 31, `isAllZero` first vs. last byte)

#### 1.4 Error Handling Unification
- [x] Define top-level `GmError` error set in `src/root.zig`
- [x] Standardize error naming across all modules:
  - `InvalidEncoding`, `InvalidKey`, `VerificationFailed`, etc.
  - [x] SM9 (`sm9.standard.Error`, `sm9.hash.HashError`, `sm9.pairing.PairingError`)
  - [x] SM2 (`signature.SignError`/`VerifyError`, `encryption.Error`, `key_exchange.Error`, `kp.Error`, `utils.KdfError`) — error sets are subsets of `GmError`
  - [x] SM3 / SM4 / ZUC / `secure` / `random` are infallible by design; documented as "Errors: none"
- [x] Ensure all public functions return proper error unions (`KeyPair.generate`, `KeyExchangeContext.init` and `SM2.random` no longer `catch unreachable`; `assert`-based preconditions of SM4/ZUC are documented)
- [x] Add error documentation to all public APIs
  - [x] SM9 (`src/sm9/standard.zig`)
  - [x] SM2, SM3, SM4, ZUC, `common.Field`, `sm9.zig`, `sm9/hash.zig`

---

### Phase 2: Versioning & Quality (v0.2.0) — *Release Readiness* ✅

> **Goal:** Establish proper versioning, documentation, and quality gates.
>
> **Status:** complete. `v0.1.0` is tagged; the Phase 2 work is in `main` with the
> version bumped to `0.2.0` (tag to be cut following [RELEASE.md](RELEASE.md)).

#### 2.1 Semantic Versioning & Release Process
- [x] Set version to `0.1.0` in `build.zig.zon` (tagged `v0.1.0`; now bumped to `0.2.0`)
- [x] Create `CHANGELOG.md` following [Keep a Changelog](https://keepachangelog.com/) format
- [x] Create `RELEASE.md` with release checklist
- [x] Set up GitHub Releases with auto-generated changelogs — `.github/workflows/release.yml` runs the checks on the tagged commit and calls `gh release create --generate-notes`, prepending the CHANGELOG section
- [x] Add version string to library info (`src/sm9.zig` pattern → all modules) — `src/version.zig` is the single source; `gmlib`, `sm2`, `sm3`, `sm4`, `sm9`, `zuc` all export `version`, `version_string`, `getVersion`; `scripts/check_version.sh` keeps it in sync with `build.zig.zon` and `CHANGELOG.md`

#### 2.2 Documentation
- [x] Add doc comments (`///`) to all public functions, types, and constants — 467/467 public declarations, enforced by `scripts/doc_lint.py` in CI
- [x] Generate API documentation with `zig build docs` → `zig-out/docs/api/index.html` (Zig autodoc)
- [x] Create `docs/` directory with:
  - [x] `docs/architecture.md` — Module structure and data flow
  - [x] `docs/security.md` — Security considerations, threat model, limitations
  - [x] `docs/performance.md` — Benchmark methodology, results and regression detection
  - [x] `docs/interop.md` — Interoperability with other GM implementations
  - [x] `docs/standards.md` — GM/T standard compliance matrix
- [x] Add usage examples to each module's doc comments — every module has a runnable example; the samples are compiled and executed by `src/test/doc_examples_test.zig`
- [x] Create `docs/quickstart.md` — 5-minute getting started guide

#### 2.3 Testing Improvements
- [x] Add code coverage reporting to CI — `zig build coverage` (kcov) + the `coverage` CI job, report uploaded as an artifact
- [x] Add fuzz testing with `std.testing.fuzz` (`src/test/fuzz_test.zig`; `zig build fuzz` builds the instrumented binary; CI runs the embedded corpus):
  - [x] SM3 hash — roundtrip and collision resistance (streaming == one-shot, distinct messages differ)
  - [x] SM4 encrypt/decrypt — roundtrip for all modes (ECB/CBC/CTR/GCM)
  - [x] SM2 sign/verify — roundtrip and invalid signature rejection
  - [x] SM2 encrypt/decrypt — roundtrip (both ciphertext formats + serialization)
  - [x] DER encoding/decoding — roundtrip
  - (ZUC keystream + EIA3 MAC roundtrip was added as well)
- [x] Add property-based tests (`src/test/property_test.zig`, fixed seed):
  - [x] `sign(verify) == true` for random messages
  - [x] `decrypt(encrypt) == plaintext` for random data
  - [x] Key exchange shared key equality
  - (also SEC1 point encoding and SM4/ZUC roundtrips)
- [x] Add memory leak detection (Valgrind in CI) — `src/leak_check.zig` + `zig build valgrind` + the `valgrind` CI job; every test additionally runs under `std.testing.allocator`, which fails on leaks
- [x] Add SM9 boundary vectors for ID length, message length, and nonce range
- [x] Add SM9 performance tests with timeout guards (`src/test/sm9_perf_test.zig`: pairing, key extraction, sign/verify, encrypt/decrypt, with 10-20x headroom)

#### 2.4 CI/CD Enhancements
- [x] Add multi-platform matrix: Linux x86_64, macOS arm64, Windows x86_64 — `test` job matrix in `.github/workflows/ci.yml`
- [x] Add Zig version matrix: 0.17.x
- [x] Add WASM build verification in CI — `wasm` job builds `wasm32-freestanding` (exports only) and `wasm32-wasi`; the freestanding build was fixed in this phase (`src/wasm.zig`, bench skipped for freestanding targets)
- [x] Add `zig fmt --check` as required CI step — `lint` job, no longer `continue-on-error`
- [x] Add performance regression detection (compare benchmark results across commits) — `bench --json` + `scripts/perf_check.py` + the `benchmark` job (baseline in the Actions cache, 1.5x threshold)
- [x] Add security linting (detect non-constant-time comparisons, insecure RNG usage) — `scripts/ct_lint.sh` (constant-time) and `scripts/security_lint.sh` (RNG choke point, no debug output in library code, wipe helpers), both in the `lint` job

---

### Phase 3: Feature Completeness (v0.3.0) — *Standard Compliance* ✅

> **Goal:** Fill in missing algorithm features for full GM/T standard compliance.
>
> **Status:** complete and tagged `v0.3.0` (2026-12-18), except for the two
> items noted as not applicable (SM9 certificate format) or deferred
> (Miller-loop projective rewrite — carried into Phase 4).

#### 3.1 SM3 Enhancements
- [x] Add CMAC mode (GM/T 0004-2012) — GM/T 0004 defines only the hash and HMAC, so `sm3.CMAC`/`sm3.cmac` is the SP 800-38B CMAC structure instantiated over the SM3 compression function used as a keyed PRF (documented in the source); the interoperable CMAC is `sm4.SM4_CMAC`. Vectors from an independent reference implementation (`sm3_modes_test.zig`)
- [x] Add HKDF (based on SM3) — `sm3.hkdfExtract` / `hkdfExpand` / `hkdf`, RFC 5869
- [x] Add PBKDF2 (based on SM3) — `sm3.pbkdf2Into` / `sm3.pbkdf2`, RFC 2898/8018
- [x] Add SM3-XOF (extendable output function) if specified in standards — no GM/T standard defines one, so `sm3.Xof` is the SM2 KDF construction (GM/T 0003.4) as a squeeze interface, labelled as such

#### 3.2 SM4 Enhancements
- [x] Add CFB mode (Cipher Feedback) — `sm4.SM4_CFB` (CFB128), OpenSSL vectors
- [x] Add OFB mode (Output Feedback) — `sm4.SM4_OFB`, OpenSSL vectors
- [x] Add CCM mode (Counter with CBC-MAC) — `sm4.SM4_CCM` (RFC 3610, 12-byte nonce, 4..16-byte tags)
- [x] Add key wrapping mode (SM4-KW) — `sm4.SM4_KW` (RFC 3394)
- [x] Optimize GCM with carry-less multiplication (CLMUL) where available — CLMUL needs target-specific intrinsics the language does not expose portably, so instead the GHASH multiply became a **4-bit Shoup table over `u128`** (no CLMUL required): GCM 64 KB 4.94 ms → 1.24 ms (~4x). `sm4.SM4_CMAC` was added alongside

#### 3.3 SM2 Enhancements
- [x] Add certificate handling:
  - [x] X.509 certificate parsing (SM2-specific extensions) — `sm2.x509.Certificate.parse` + extension iterator
  - [x] Certificate generation — `sm2.x509.CertificateBuilder` (v3, extensions, SM2-with-SM3); verified by `openssl verify`
  - [x] `subjectAltName` encoding (`subjectAltNameValue`) and hostname matching (`verifyHostName`, shared with `std.crypto.Certificate.Parsed.verifyHostName`)
  - [x] CRL parsing — `sm2.x509.Crl` (+ `isRevoked`, signature verification)
- [x] Add PKCS#8 private key format (DER/PEM) — `sm2.keys.encodePrivateKeyDer/Pem`, `decodePrivateKeyDer/Pem` (byte-identical to OpenSSL)
- [x] Add SPKI public key format (DER/PEM) — `sm2.keys.encodePublicKeyDer/Pem`, `decodePublicKeyDer/Pem`
- [x] Add PKCS#10 CSR generation — `sm2.x509.CsrBuilder` (+ `Csr.parse`), passes `openssl req -verify`
- [x] Add SM2 with SM3 precomputed hash mode (already partially implemented)
- [x] Add SM2 key derivation (KDF with SM3)

#### 3.4 SM9 Enhancements
- [x] Add a BN254 Fp/Fp2/Fp4/Fp12 and G1/G2 foundation validated against external SM9 vectors
- [x] Replace the legacy SM9 pairing with a standard R-ate/Tate pairing
- [x] Implement the standard SM9 sign/verify/encrypt/decrypt core on the new pairing
- [x] Implement standard SM9 key agreement on the new core
- [x] Remove the legacy `SM9Context`/`sign`/`encrypt` public APIs and their tests
- [x] Cross-validate the standard core with the local GmSSL CLI/C implementation — `scripts/sm9_gmssl_interop.sh` (GmSSL 3.3.0-dev, both directions: `gmssl sm9sign` → our verify, our signature → `gmssl sm9verify success`); committed GmSSL fixtures re-checked by `src/test/sm9_gmssl_interop_test.zig`
- [x] Add batch signature verification — `sm9.standard.verifyBatch` (one `e(P1, Ppub)` per batch, per-item results)
- [x] Add key derivation (KDF with SM3)
- [x] Add identity-based key agreement (already implemented, verify completeness)
- [ ] Add SM9 certificate format support — **not applicable**: no GM/T standard defines an SM9 certificate; identities are raw byte strings and GmSSL's only SM9 PEM formats are the master/user keys, whose encodings are documented in `docs/interop.md`
- [x] Optimize pairing computation (Montgomery, Frobenius, Jacobian, comb table)
- [ ] Optimize Miller loop with projective coordinates and sparse line functions — deferred to Phase 4 with the other performance work (the pairing is 1.35x GmSSL, the smallest gap of the SM9 operations)

#### 3.5 ZUC Enhancements
- [x] Add ZUC-256 keystream and 32/64/128-bit MAC
- [x] Add GmSSL-aligned ZUC-256 draft vectors
- [x] Add stream cipher mode documentation
- [x] Add EEA3/EIA3 integration tests

---

### Performance Gap Analysis (2026-12-18, Zig 0.17.1 ReleaseFast)

Current measurements and GmSSL 3.3.0-dev comparisons are recorded in
[docs/performance.md](docs/performance.md). The remaining opportunities, in
priority order:

| Priority | Area | Current gap | Code location | Main cost | Candidate optimization | Expected effect |
|---|---|---|---|---|---|---|
| P0 | SM4 GCM | GCM 64 KB ~4.94 ms vs ECB ~0.51 ms | `src/sm4.zig` `gfMul` / `ghash` | Bitwise GF(2^128) multiply: 128 bit iterations per block | 4-bit Shoup GHASH table or 8-bit table; no CLMUL required | Multi-fold GCM improvement |
| P1 | ZUC keystream | crypt ~1.4–1.6x slower than GmSSL | `src/zuc.zig` `generateKeyword` / `generateKeystream` | Struct reloads/stores and LFSR shifts per keyword | Keep LFSR/R1/R2 in locals for the whole keystream loop | ~10–25% |
| P1 | SM9 key extraction | ~3.0x slower than GmSSL (pairing ~1.35x) | `src/sm9/standard.zig` `invN` / `mulN` | 256-bit binary EEA and `u512 % N` | Montgomery arithmetic modulo N or faster inverse | Cut key extraction materially |
| P2 | SM2 verify/encrypt/decrypt | ~3.0–3.4x slower than GmSSL (keygen/sign already faster) | `src/sm2/group.zig` `mulWindow`, `mulWnaf`, `mulDoubleBasePublic` | Arbitrary-point scalar multiplication and field/point arithmetic | 5-bit constant-time window, joint sparse form, fewer field ops | Narrow ~3x gap |
| P3 | SM3 | already ~0.88–0.93x of GmSSL (faster) | `src/sm3.zig` | Single-message path already competitive | Multi-buffer SIMD only for batch throughput | Small for single message |

The P0–P2 items are algorithmic and portable; no assembly backend is required
for them.

---

### Phase 4: Performance Optimization (v0.4.0) — *Production Speed*

> **Goal:** Achieve competitive performance with reference implementations.

#### 4.1 SIMD Optimizations
- [ ] SM3: AVX2 / NEON vectorized implementation
- [ ] SM4: AVX2 / NEON parallel block encryption
- [ ] SM4 GCM: CLMUL-based GHASH
- [ ] Conditional compilation with `@import("builtin")` target CPU features

#### 4.2 Algorithmic Optimizations (no assembly)
- [x] SM2: fixed-base 4-bit comb table for `G`
- [x] SM2: 4-bit window with mixed addition and batch inversion
- [x] SM2: 5-bit wNAF for public scalar multiplication
- [x] SM2: Jacobian doubling specialized for `a = -3`
- [x] SM9: Montgomery Fp multiplication, precomputed Frobenius, Jacobian scalar multiplication
- [x] SM9: fixed-base 4-bit comb table and binary extended-Euclid mod-N inverse
- [ ] SM4 GCM: replace bitwise GHASH with a 4-bit Shoup table or 8-bit table
- [ ] ZUC: local-state keystream loop (keep LFSR/R1/R2 in registers)
- [ ] SM9: Montgomery arithmetic modulo N / faster key-extraction inverse
- [ ] SM2: constant-time 5-bit secret window or signed-window scalar multiplication
- [ ] SM2: genuine simultaneous double-base multiplication for verify
- [ ] SM9: projective coordinates + sparse line functions for Miller loop
- [ ] SM3: multi-buffer SIMD for batch hashing

> Assembly backends are intentionally not planned; the project targets portable
> Zig implementations.

#### 4.3 Benchmarking Infrastructure
- [x] Standardize benchmark methodology (warmup, iterations, statistical analysis)
- [ ] Add benchmark comparison with:
  - [ ] Tongsuo (LibreSSL fork with GM support)
  - [x] GmSSL (`scripts/bench_gmssl_sm9.c`, `scripts/bench_gmssl_all.c`)
  - [ ] Bouncy Castle (Java GM implementation)
- [x] Add benchmark results to `docs/performance.md`
- [ ] Add performance regression CI job

#### 4.4 Memory Optimization
- [ ] Reduce allocations in hot paths (SM4 block cipher, SM3 hash)
- [ ] Implement object pooling for repeated operations
- [ ] Add `noalias` and `align` hints for better compiler optimization

---

### Phase 5: Interoperability & Ecosystem (v0.5.0) — *Broader Adoption*

> **Goal:** Enable use in real-world applications and integration with other systems.

#### 5.1 C FFI Bindings
- [ ] Create `include/gm-zig.h` with C-compatible API
- [ ] Export all algorithms via `extern` functions
- [ ] Add `pkg-config` file (`gm-zig.pc`)
- [ ] Test C interop with a small C program

#### 5.2 Language Bindings
- [ ] Python bindings (via C FFI + ctypes/cffi)
- [ ] Go bindings (via C FFI + cgo)
- [ ] Node.js bindings (via N-API or ffi-napi)
- [ ] Document binding usage in `docs/bindings.md`

#### 5.3 PKI Infrastructure
- [ ] SM2 certificate chain validation
- [ ] SM2 OCSP responder support
- [ ] SM2 TLS cipher suite support (GM/T 0024-2014)
- [ ] Integration guide for using with existing TLS libraries

#### 5.4 WASM Improvements
- [ ] Optimize WASM binary size (tree shaking, dead code elimination)
- [ ] Add Web Crypto API compatibility layer
- [ ] Add npm package for browser usage
- [ ] Add WASI-native random number source

---

### Phase 6: Compliance & Audit (v1.0.0) — *Production Ready*

> **Goal:** Achieve production-grade security certification readiness.

#### 6.1 Standards Compliance Verification
- [x] Complete GM/T standard test vector coverage for all algorithms
- [x] Cross-validate with GmSSL reference implementation outputs
- [ ] Create compliance matrix document (`docs/standards.md`)
- [x] Add automated standard vector testing to CI

#### 6.2 Security Audit
- [ ] Engage third-party security audit firm
- [ ] Address all findings from audit
- [ ] Publish audit report (redacted if necessary)
- [ ] Implement ongoing security review process

#### 6.3 Formal Verification (Stretch Goal)
- [ ] Formal verification of critical field arithmetic
- [ ] Prove constant-time properties for signature verification
- [ ] Verify SM2/SM9 curve point operations

#### 6.4 Release Process
- [ ] Set version to `1.0.0`
- [ ] Create `SECURITY.md` with vulnerability disclosure policy
- [ ] Create `SUPPORT.md` with version support policy
- [ ] Set up automated release notes generation
- [ ] Publish to package registries (if applicable)

---

## 📋 Implementation Priority Matrix

| Priority | Phase | Effort | Impact | Dependencies |
|----------|-------|--------|--------|--------------|
| 🔴 P0 | Phase 1.1 | Medium | Critical | None |
| 🔴 P0 | Phase 1.2 | Medium | Critical | None |
| 🔴 P0 | Phase 1.3 | High | Critical | Phase 1.1 |
| 🟡 P1 | Phase 2.1 | Low | High | Phase 1 |
| 🟡 P1 | Phase 2.3 | Medium | High | Phase 1 |
| 🟡 P1 | Phase 3.1-3.5 | High | High | Phase 1 |
| 🟢 P2 | Phase 2.2 | Medium | Medium | Phase 2.1 |
| 🟢 P2 | Phase 4.1-4.4 | High | Medium | Phase 1 |
| 🟢 P2 | Phase 5.1-5.4 | High | Medium | Phase 3 |
| ⚪ P3 | Phase 6.1-6.4 | Very High | High | All phases |

---

## 🏗️ Technical Debt Backlog

### Short-term (Fix in Phase 2)
- [x] `src/root.zig` — unified error set `GmError` with comptime subset checks
- [x] `src/sm9.zig` — version info only in SM9; now `src/version.zig` feeds every module
- [x] `src/sm4.zig` — verify all modes have proper deinit patterns
- [ ] `src/common.zig` — Field type lacks secure zeroing methods
- [x] `CHANGELOG.md`, `RELEASE.md`, `docs/` (architecture, security, performance, standards, interop, quickstart)
- [ ] `SECURITY.md` with a vulnerability disclosure policy (planned for Phase 6.4)

### Medium-term (Fix in Phase 3-4)
- [ ] SM3 missing CMAC, HKDF, PBKDF2
- [ ] SM4 missing CFB, OFB, CCM modes
- [ ] SM2 missing certificate handling, PKCS#8/SPKI formats
- [ ] No SIMD optimizations anywhere
- [ ] No benchmark comparison with reference implementations

### Long-term (Fix in Phase 5-6)
- [ ] No C FFI bindings
- [ ] No language bindings
- [ ] No PKI/TLS integration
- [ ] No third-party security audit
- [ ] No formal verification

---

## 📈 Success Metrics

| Metric | Current | v0.1.0 | v0.2.0 | v0.3.0 | v0.4.0 | v1.0.0 |
|--------|---------|--------|--------|--------|--------|--------|
| **Tests** | ✅ All pass | ✅ All pass | 350+ | 400+ | 400+ | 500+ |
| **Fuzz targets** | 0 | 0 | 3+ | 5+ | 5+ | 8+ |
| **Code coverage** | Unknown | Unknown | 80%+ | 85%+ | 85%+ | 90%+ |
| **CSPRNG** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Secure memory** | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Doc comments** | 100%* | 100% | 60%+ | 80%+ | 80%+ | 95%+ |
| **CI platforms** | 1 | 1 | 3+ | 3+ | 3+ | 4+ |
| **SM modes** | 5 | 5 | 5 | 8+ | 8+ | 8+ |
| **Version** | 0.0.0 | 0.1.0 | 0.2.0 | 0.3.0 | 0.4.0 | 1.0.0 |
| **Benchmark tools** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM9 compliance** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 precomputed hash** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Constant-time compare** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

---

## 🤝 Contributing Guidelines

See [CONTRIBUTING.md](CONTRIBUTING.md) (to be created in Phase 2).

### How to Pick an Issue

1. **Security-first:** Issues tagged `security` take priority
2. **Good first issue:** Look for `good-first-issue` label
3. **Algorithm-specific:** Tagged `sm2`, `sm3`, `sm4`, `sm9`, `zuc`
4. **Cross-cutting:** Tagged `ci`, `docs`, `performance`, `testing`

---

## 📝 Notes

- All phases are sequential — do not skip phases
- Security issues (Phase 1) must be resolved before any public release
- Performance optimizations (Phase 4) should not compromise constant-time guarantees
- Compliance verification (Phase 6) requires all previous phases complete
- This roadmap is a living document — update as priorities shift

---

*Last updated: 2026-12-18 (v0.3.0 tagged; Phase 4 in progress)*
