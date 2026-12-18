# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-18

Phase 3 of `ROADMAP.md`: standard-compliance features missing from v0.2.0 —
the SM3/SM4 constructions and modes, the SM2 key and certificate formats, and
SM9 batch verification with GmSSL cross-validation.

### Added

- **SM3 constructions** (`sm3.zig`): `CMAC`/`cmac` (SP 800-38B CMAC structure
  over the SM3 compression function), `hkdfExtract`/`hkdfExpand`/`hkdf`
  (RFC 5869), `pbkdf2Into`/`pbkdf2` (RFC 2898), and the counter-mode
  extendable-output function `Xof`. Errors are reported through the new
  `sm3.KdfError` (`InvalidLength`, `InvalidInput`, `OutOfMemory`).
- **SM4 modes** (`sm4.zig`): `SM4_CFB` (CFB128), `SM4_OFB`, `SM4_CCM`
  (RFC 3610, 12-byte nonce, 4..16-byte tags), `SM4_KW` (RFC 3394 key wrap) and
  `SM4_CMAC`/`cmac` (SP 800-38B).
- **SM2 key formats** (`sm2/keys.zig`): PKCS#8 private keys and
  SubjectPublicKeyInfo public keys in DER and PEM — byte-identical to OpenSSL's
  output for the same key, with the embedded public key verified against the
  private key on decode.
- **X.509** (`sm2/x509.zig`): `Certificate.parse` (v1–v3, extensions, SM2
  public keys), `CertificateBuilder` (v3, extensions, SM2-with-SM3),
  `Crl.parse` with `isRevoked`, `Csr.parse` and `CsrBuilder` (PKCS#10 with
  `extensionRequest`), `encodeName`/`commonName` for distinguished names, and
  extension value helpers (`basicConstraintsValue`, `keyUsageValue`,
  `extKeyUsageValue`, `keyIdentifierValue`).
- **SM9**: `sm9.standard.verifyBatch` verifies many signatures under one master
  public key, computing `e(P1, Ppub)` once per batch.
- **`subjectAltName` support**: `x509.subjectAltNameValue` (`dns` / `ip`
  entries, also usable through `ExtensionInput.Kind.subject_alt_name`) and
  `Certificate.verifyHostName`, which matches as RFC 6125 prescribes and agrees
  with `openssl verify -verify_hostname` / `-verify_ip`.
- **X.509 SAN fixture** from OpenSSL (`src/test/data/sm2_cert_san.{der,pem}`)
  backing the hostname tests.
- **ASN.1 codecs**: `gmlib.der` (Reader/Builder, comptime OID encoding, DER
  time parsing/formatting) and `gmlib.pem` (RFC 7468).
- **Interop tooling**: `scripts/sm9_gmssl_interop.sh` +
  `scripts/sm9_gmssl_interop.zig` cross-validate SM9 against the GmSSL CLI in
  both directions; committed fixtures from GmSSL and OpenSSL back the new
  tests in `src/test/`.
- Tests: `sm3_modes_test.zig`, `sm4_modes_test.zig`, `sm2_keys_test.zig`,
  `sm2_x509_test.zig`, `sm9_gmssl_interop_test.zig`; new fuzz harnesses for the
  SM4 AEAD/wrap/CMAC modes, the SM3 KDFs and the DER/PEM/X.509 parsers; new
  leak-check coverage; new benchmarks (SM4 CCM/CMAC/KW, SM3 CMAC/PBKDF2).

### Changed

- **DER and X.509 primitives now come from the standard library wherever it has
  them**: `der.tag.*` identifiers are built from
  `std.crypto.Certificate.der.Identifier`/`Tag`, `der.parseTime` delegates to
  `std.crypto.Certificate.parseTime` (which now picks `UTCTime` vs
  `GeneralizedTime` from the tag instead of the string length, and accepts
  fractional seconds in `GeneralizedTime`), and `Certificate.verifyHostName`
  reuses `std.crypto.Certificate.Parsed.verifyHostName`. `der.parseTime` takes
  the `der.Element` instead of its content bytes for that dispatch, and the
  duplicate civil-date arithmetic went away.
- **SM4-GCM GHASH is table-driven**: a 4-bit Shoup table built in `init` and a
  `u128` polynomial representation replace the bit-at-a-time multiply
  (`SM4_GCM` no longer keeps an `h: [16]u8` field). GCM 64 KB seal went from
  4.94 ms to 1.24 ms (~4x); the standard vectors are unchanged.
- `gmlib.sm2` re-exports `keys` and `x509`; `gmlib` re-exports `der` and `pem`.
- `docs/standards.md`, `docs/interop.md`, `docs/architecture.md`,
  `docs/performance.md` and `README.md` document the new APIs, the OpenSSL /
  GmSSL interoperability matrix and the SM2 X.509 identity difference.

### Security

- `sm3.CMAC`, `SM4_CMAC`, HKDF/PBKDF2 outputs and the PKCS#8 buffers are
  cleared with `secure.zero` when they hold key material.
- X.509 / CRL / CSR signature comparisons use the SM2 verifier's constant-time
  `h` comparison; `SM4_KW.unwrap` checks the RFC 3394 integrity value in
  constant time and zeroes the output buffer on failure.

## [0.2.0] - 2026-12-18

Release-readiness work from `ROADMAP.md` Phase 2: versioning, documentation,
testing and CI.

### Added

- `src/version.zig` is the single in-code version source (`gmlib.version`,
  `gmlib.version_string`, `gmlib.getVersion`), re-exported by every algorithm
  module; `scripts/check_version.sh` keeps it in sync with `build.zig.zon` and
  `CHANGELOG.md`.
- `CHANGELOG.md`, `RELEASE.md` (release checklist) and
  `.github/workflows/release.yml` (verifies a `v*` tag and publishes the GitHub
  Release with generated notes plus the CHANGELOG section).
- Documentation: `docs/architecture.md`, `docs/standards.md`,
  `docs/interop.md`, `docs/quickstart.md`; `zig build docs` renders the API
  reference (Zig autodoc) into `zig-out/docs/api`.
- Doc comments on every public declaration (467/467), checked by
  `scripts/doc_lint.py` in CI; the code samples from the module doc comments are
  compiled and executed by `src/test/doc_examples_test.zig`.
- Property-based tests (`src/test/property_test.zig`, fixed seed) for SM3, SM4,
  ZUC, SM2 signatures, encryption, key exchange, DER encoding and SEC1 points.
- `std.testing.fuzz` harnesses (`src/test/fuzz_test.zig`) for SM3, SM4, ZUC,
  SM2 sign/verify and encrypt/decrypt, and DER encoding; `zig build fuzz` builds
  the instrumented binary.
- SM9 performance guard tests (`src/test/sm9_perf_test.zig`) with generous
  timeouts for pairing, key extraction, sign/verify and encrypt/decrypt.
- Memory-leak checks: `src/leak_check.zig` (`zig build valgrind`) drives the
  allocator-heavy APIs under `valgrind --leak-check=full`, plus the usual
  `std.testing.allocator` leak detection in every test.
- `zig build coverage` (kcov) and `zig build test-bin` (installs the test
  executable as `zig-out/bin/gm-tests`).
- `bench --json` emits machine-readable results; `scripts/perf_check.py`
  compares them against a baseline and CI fails on a >1.5x regression.
- `scripts/security_lint.sh`: no non-cryptographic RNG in the crypto modules,
  `std.Io.random` only in `src/random.zig`, no debug output in library code,
  wipe helpers wired up.
- CI matrix across Linux x86_64, macOS arm64 and Windows x86_64, plus jobs for
  WASM builds (freestanding + WASI), coverage, valgrind and benchmark
  regression detection.

### Changed

- `zig fmt --check build.zig src` is a required CI step (it used to be
  advisory).
- `src/root.zig` now re-exports `random` (the CSPRNG wrapper).
- `zig build bench` is rejected with a clear message for freestanding WASM
  targets instead of failing to compile.

### Fixed

- `wasm32-freestanding` build: `src/wasm.zig` uses the current `io`-taking SM2
  API, the current panic handler signature and `std.heap.wasm_allocator`; the
  benchmark executable is no longer built for freestanding WASM targets.

## [0.1.0] - 2026-12-18

First tagged release. The library implements the GM/T algorithm family in
portable Zig, with the Phase 1 (security hardening) work from `ROADMAP.md`
complete.

### Added

- **SM2** (GM/T 0003-2012): signature (with SM3 pre-hash mode), public-key
  encryption (C1C2C3 / C1C3C2), key exchange with key confirmation, key pairs,
  SEC1 point encoding and DER signature encoding.
- **SM3** (GM/T 0004-2012): hash, HMAC, streaming hasher.
- **SM4** (GM/T 0002-2012): ECB, CBC, CTR, GCM and XTS modes, T-table round
  function.
- **SM9** (GM/T 0044-2016): BN254 Fp/Fp2/Fp4/Fp12 arithmetic, R-ate pairing,
  signature, identity-based encryption and key agreement.
- **ZUC** (GM/T 0001-2012): ZUC-128 stream cipher, EEA3 confidentiality, EIA3
  integrity, ZUC-256 keystream and 32/64/128-bit MAC, AEAD helper.
- `secure` helpers: memory zeroing, constant-time comparison and all-zero scan.
- `src/root.zig`: unified `GmError` error taxonomy with comptime subset checks.
- `src/version.zig` and `version` / `version_string` / `getVersion` in `gmlib`
  and every algorithm module.
- `scripts/ct_lint.sh`: source-level constant-time regression lint, run in CI.
- `docs/security.md` and `docs/performance.md`.
- Benchmarks (`zig build bench`) with built-in comparisons against GmSSL.

### Changed

- Error handling: every public SM2/SM9 function returns a documented error set
  that is a subset of `GmError`; `KeyPair.generate`, `KeyExchangeContext.init`
  and `SM2.random` return error unions instead of panicking.
- ZUC MAC and AEAD tag comparisons are constant-time
  (`secure.constantTimeEqual`).

### Security

- Secret material is zeroed after use: private keys, nonces, shared secrets,
  KDF streams, SM3 HMAC pads, SM4/ZUC mode temporaries and allocator buffers
  holding plaintext (audited in `docs/security.md`).
- All authentication comparisons use constant-time helpers, guarded by
  `scripts/ct_lint.sh` and `test "Constant-time properties"`.

[Unreleased]: https://github.com/zhaozg/gm-zig/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/zhaozg/gm-zig/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zhaozg/gm-zig/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zhaozg/gm-zig/releases/tag/v0.1.0
