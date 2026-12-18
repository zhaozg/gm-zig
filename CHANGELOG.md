# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `docs/architecture.md`, `docs/standards.md`, `docs/interop.md`,
  `docs/quickstart.md` and `zig build docs` (Zig autodoc HTML for the `gmlib`
  module).
- Property-based tests (`src/test/property_test.zig`) and `std.testing.fuzz`
  harnesses (`src/test/fuzz_test.zig`) for SM3, SM4, SM2 and DER encoding.
- `zig build coverage` (kcov) and a coverage job in CI.
- Multi-platform CI matrix (Linux x86_64, macOS arm64, Windows x86_64), a WASM
  build job, performance-regression detection (`zig build bench --json` +
  `scripts/perf_check.sh`) and security linting (`scripts/security_lint.sh`).

### Changed

- `zig fmt --check` is now a required CI step (it used to be advisory).

### Fixed

- `wasm32-freestanding` build: `src/wasm.zig` uses the current `io`-taking SM2
  API and the benchmark executable is no longer built for WASM targets.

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

[Unreleased]: https://github.com/zhaozg/gm-zig/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zhaozg/gm-zig/releases/tag/v0.1.0
