# GM-Zig Roadmap

> A comprehensive implementation of Chinese National Cryptographic Standards (GM/T) in Zig.
>
> **Current version:** 0.4.0 · **Tagged:** `v0.1.0`, `v0.2.0`, `v0.3.0`, `v0.4.0` · **Zig:** 0.17.x · **Tests:** 380 passing

**Scope.** This roadmap covers the library: algorithms, correctness, security,
performance. Ecosystem work that used to be *Phase 5* — C FFI plus `pkg-config`,
Python/Go/Node bindings, PKI/TLS integration, browser packaging — has been
**dropped** as out of scope (see [Not planned](#not-planned)). Phase numbers
were compacted afterwards, so the compliance phase formerly called "Phase 6" is
now **Phase 5**.

---

## Status at a glance

| Area | State | Notes |
|------|-------|-------|
| **SM2** | ✅ Complete | Signature (with precomputed hash), key exchange, encryption, KDF, PKCS#8/SPKI, X.509/CRL/CSR |
| **SM3** | ✅ Complete | Hash, HMAC, CMAC, HKDF, PBKDF2, XOF, multi-buffer `hashMany` |
| **SM4** | ✅ Complete | ECB, CBC, CTR, CFB, OFB, GCM, CCM, XTS, KW, CMAC (T-table) |
| **SM9** | ✅ Complete | Sign, encrypt, key agreement, batch verify, R-ate pairing on BN254 |
| **ZUC** | ✅ Complete | Stream cipher, EEA3, EIA3, ZUC-256 keystream + 32/64/128-bit MAC |
| **Field arithmetic** | ✅ Complete | Montgomery form, constant-time `Field` type; no assembly by design |
| **WASM** | ✅ Complete | `wasm32-freestanding` (exports in `src/wasm.zig`) and `wasm32-wasi` build in CI |
| **CSPRNG** | ✅ Complete | System CSPRNG + WASM Web Crypto fallback |
| **Test suite** | ✅ 380 passing | Fake/real vectors, property tests, fuzz harnesses, leak check |
| **Benchmarking** | ✅ Complete | `zig build bench`, JSON output, regression job, three reference implementations |

### Open gaps & risks

| Category | Severity | Issue |
|----------|----------|-------|
| **Security** | 🟡 High | Long-lived key storage outside the zeroed SM2/SM9 paths relies on the caller; `common.Field` has no secure-zeroing helper (`docs/security.md`) |
| **Security** | 🟡 High | Authentication comparisons use constant-time helpers, guarded by `scripts/ct_lint.sh`; ct-verif itself is not run (needs an F* toolchain) |
| **Correctness** | 🟢 Medium | SM9 cross-validated with GmSSL in both directions, SM2/SM3/SM4 against OpenSSL and GmSSL vectors; more boundary vectors and randomized differential testing would still help |
| **Performance** | 🟢 Medium | SM2 verify/encrypt/decrypt remain ~1.8–2.0x slower than GmSSL (portable 64-bit field code vs. `mulx/adcx` assembly), and key generation 3.7x (the system CSPRNG plus the one inversion that normalises the public key); SM2 sign is 0.51x, or 0.38x through a cached `Signer`, and the `Z_A` digest is now 1 µs. SM3 and SM4 are at 0.72–1.05x |
| **Compliance** | 🟡 High | No third-party audit, no formal verification |
| **API** | 🟢 Medium | Errors unified under `GmError`; allocator conventions still differ between modules (owned buffers vs. caller buffers) |
| **Testing** | 🟢 Medium | Coverage (kcov) and valgrind jobs run in CI; no long-running fuzz campaign, no coverage threshold gate |
| **Documentation** | ✅ Good | 686/686 public declarations documented (enforced by `scripts/doc_lint.py`), `zig build docs`, seven guides in `docs/`; no `CONTRIBUTING.md` yet |
| **Standards coverage** | ✅ Good | No GM/T standard defines an SM9 certificate format — identities are raw byte strings |
| **CI/CD** | ✅ Good | Six jobs: lint, test (Linux/macOS/Windows), wasm, coverage, valgrind, benchmark; no scheduled fuzzing job |
| **Bindings** | ⚪ Out of scope | No C FFI, language bindings or TLS glue — dropped with Phase 5 (see [Not planned](#not-planned)) |

---

## Completed phases

Full detail for each release is in [CHANGELOG.md](CHANGELOG.md); the measured
numbers are in [docs/performance.md](docs/performance.md).

### Phase 1 — Security Hardening · `v0.1.0` ✅

- `secure.zero` / `zeroValue` / `zeroSlice` on every secret path (SM2 keys,
  shared secrets, SM9 user keys; SM4/ZUC schedules), plus an audit of the
  allocator-backed buffers written up in [docs/security.md](docs/security.md).
- Constant-time comparisons for signature verification, GCM tags and SM9
  pairing/hash/C3 checks; `scripts/ct_lint.sh` guards them in CI.
- Unified `GmError` taxonomy, per-module error sets, documented errors on every
  public API.

### Phase 2 — Versioning & Quality · `v0.2.0` ✅

- `src/version.zig` as the single version source, kept in sync with
  `build.zig.zon` and `CHANGELOG.md` by `scripts/check_version.sh`;
  `RELEASE.md` checklist and a tag-triggered release workflow.
- Documentation: `///` on every public declaration, `zig build docs`,
  `docs/` (architecture, security, performance, interop, standards, quickstart),
  runnable examples compiled by `doc_examples_test.zig`.
- Testing: property tests, `std.testing.fuzz` harnesses (9 targets), kcov
  coverage job, valgrind leak job, SM9 boundary and perf-guard tests.
- CI: Linux/macOS/Windows matrix, WASM builds, `zig fmt --check`,
  benchmark regression (`scripts/perf_check.py`, 1.5x threshold), `ct_lint` and
  `security_lint`.

### Phase 3 — Feature Completeness · `v0.3.0` ✅

- SM3: CMAC, HKDF, PBKDF2, XOF. SM4: CFB, OFB, CCM, KW, CMAC. SM2: X.509
  parsing/building, CRL, CSR, PKCS#8, SPKI.
- SM9: new BN254 Fp/Fp2/Fp4/Fp12 + G1/G2, R-ate pairing, standard sign / verify /
  encrypt / decrypt / key agreement, batch verification, GmSSL CLI interop in
  both directions (`scripts/sm9_gmssl_interop.sh`).
- ZUC-256 keystream and 32/64/128-bit MAC with GmSSL-aligned draft vectors.
- *SM9 certificate format*: closed as not applicable — no GM/T standard defines
  one (the key PEM encodings are documented in [docs/interop.md](docs/interop.md)).

### Phase 4 — Performance · `v0.4.0` ✅

- **SM9**: Miller loop in Jacobian coordinates on the twist with sparse line
  functions, fixed-base comb for `P1`/`P2`, CIOS Montgomery multiply,
  constant-time 4-bit `f12Pow`. Pairing 10.15 → 2.08 ms, key extract 540 → 50 µs,
  sign 15.5 → 4.0 ms — **0.28–0.37x of GmSSL's time**.
- **SM2**: window tables kept in Jacobian (no table inversion), `z == 1`
  shortcut, affine public key cached in `KeyPair`. Verify 225 → 165 µs.
- **SM4**: 4 blocks per interleaved pass, vectorised CTR XOR and 4-byte GHASH
  — ECB/CTR 2x, GCM seal 2.4x, XTS 1.8x.
- **SM4-GCM**: 8-bit Shoup GHASH table with a compile-time reduction table —
  1.28 → 0.81 ms for 64 KB (~1.55x).
- **ZUC**: ring-buffer LFSR with local state, vectorised XOR in `crypt`
  (~1.15x for the state handling, 0.98x for the XOR itself).
- **SM3**: `hashMany` multi-buffer hashing over `@Vector(simd_lanes, u32)`
  (16 lanes with AVX-512F, 8 with AVX2, 4 otherwise) — 4.9x for eight 1 KB
  messages on AVX2, 8.4x per message on AVX-512.
- Benchmarked against GmSSL 3.3.0-dev, Tongsuo 8.5.0 and Bouncy Castle 1.67.
- Evaluated and rejected, with measurements: SM2 simultaneous double-base
  verification, SM2 5-bit secret window, CLMUL GHASH, AVX2/NEON SM4 block
  batches, `noalias` hints, object pooling (nothing is allocated in hot paths).

---

## Remaining work

### Phase 5 — Compliance & Audit · v1.0.0 — *Production Ready*

> **Goal:** Production-grade certification readiness. This is the only phase
> left; see [Not planned](#not-planned) for the work that was dropped.

#### 5.1 Standards compliance
- [x] GM/T test vectors for every algorithm, run in CI
- [x] Cross-validate with the GmSSL reference implementation (SM9 both directions)
- [x] Compliance matrix — [docs/standards.md](docs/standards.md)
- [ ] Randomized differential testing against OpenSSL/GmSSL (currently fixed vectors only)

#### 5.2 Security audit
- [ ] Engage a third-party security audit firm
- [ ] Address all findings
- [ ] Publish the audit report (redacted if necessary)
- [ ] Ongoing security review process

#### 5.3 Formal verification (stretch)
- [ ] Formal verification of the critical field arithmetic
- [ ] Prove constant-time properties for signature verification
- [ ] Verify SM2/SM9 curve point operations

#### 5.4 Release 1.0.0
- [ ] Set version to `1.0.0`
- [ ] `SECURITY.md` with a vulnerability disclosure policy
- [ ] `SUPPORT.md` with a version support policy
- [x] Automated release notes — `release.yml` runs `gh release create --generate-notes` and prepends the CHANGELOG section
- [ ] Publish to package registries (if applicable)

### Technical debt (open)

- [ ] `src/common.zig` — `Field` has no secure-zeroing helper; callers use `secure.zeroValue` on the limb array
- [ ] Allocator conventions differ between modules (owned buffers vs. caller buffers) — see the API gap above
- [ ] `CONTRIBUTING.md` does not exist (referenced by the contributing section below)
- [ ] `SECURITY.md` — tracked in 5.4

---

## Not planned

Dropped together with the former Phase 5 (out of scope for this library), plus
optimizations that were measured and rejected:

- **C FFI and bindings**: `include/gm-zig.h`, `extern` exports, `gm-zig.pc`,
  Python/Go/Node bindings, `docs/bindings.md`.
- **PKI/TLS integration**: SM2 certificate *chain* validation, OCSP responder,
  GM/T 0024 TLS cipher suites, guides for existing TLS stacks.
- **WASM packaging**: binary-size trimming, Web Crypto compatibility layer, npm
  package, WASI-native RNG.
- **Assembly backends**: intentionally excluded — the project targets portable Zig.
- **Target-specific SIMD intrinsics**: CLMUL GHASH and AVX2/NEON SM4 batches
  need intrinsics or inline asm; the portable equivalents (8-bit Shoup table,
  `@Vector` multi-buffer SM3) are within 1.05–1.25x of the reference assembly.

---

## Success metrics

| Metric | Now (v0.4.0) | v1.0.0 goal |
|--------|--------------|-------------|
| **Tests passing** | 380 | 500+ |
| **Fuzz targets** | 9 | 9+ with longer campaigns |
| **Code coverage** | measured per PR (kcov) | 90% with a threshold gate |
| **Doc comments** | 100% (686/686) | 100% |
| **CI platforms** | 3 (Linux, macOS, Windows) + 2 WASM targets | same |
| **SM4 modes** | 10 | 10 |
| **Reference-implementation benchmarks** | GmSSL, Tongsuo, Bouncy Castle | same |
| **Constant-time lint** | ✅ `ct_lint.sh` in CI | ✅ + audit or formal proof |
| **Secure memory** | ✅ core paths | ✅ + audit findings closed |
| **Third-party audit** | ❌ | ✅ |

---

## Contributing

See the "Contributing" section of [README.md](README.md) for build, test and
lint commands.
There is no `CONTRIBUTING.md` yet (tracked in the technical-debt list).

### How to pick an issue
1. **Security-first** — `security`-tagged issues take priority
2. **Good first issue** — look for the `good-first-issue` label
3. **Algorithm-specific** — tagged `sm2`, `sm3`, `sm4`, `sm9`, `zuc`
4. **Cross-cutting** — tagged `ci`, `docs`, `performance`, `testing`

---

## Notes

- Phases are sequential; Phase 5 requires Phases 1–4 to be complete (they are).
- Performance work must not compromise constant-time guarantees — `ct_lint.sh`
  and the timing tests in `src/test/secure_test.zig` are the guard rails.
- This roadmap is a living document — update it as priorities shift.

---

*Last updated: 2026-12-18 (v0.4.0 tagged; former Phase 5 dropped)*
