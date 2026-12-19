# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **SM4: four blocks in one interleaved pass, vectorised counter mode,
  4-byte GHASH.** A round is a chain of table-load latency, so the block
  cipher was latency-bound, not throughput-bound (98 ns per block).
  `SM4.cryptBlocks` runs `block_lanes` (4) blocks through the shared round
  keys with the chains interleaved, and ECB, CTR, XTS and GCM's counter mode
  all use it. CTR also XORs the keystream in one vector operation instead of a
  byte loop, and GHASH multiplies 4 bytes per step through four 256-entry
  tables with the reduction folded in by shifts (the 4 KB `red8` table is
  gone). 1 KB / 64 KB: ECB 7.10 → 3.84 µs / 466 → 227 µs, CTR 8.24 → 4.28 /
  531 → 257, GCM seal 12.78 → 6.86 / 747 → 310, XTS 8.11 → 4.78 / 506 → 283
  (measurement noise on this machine is ±8%: rows this work does not touch
  moved that much between the two runs). `SM4_GCM.init` builds four tables
  instead of one (0.39 → 1.45 µs) and the context is 16 KB (was 4 KB); the
  extra build is repaid after ~1 KB of plaintext (18 ns per block saved). CBC, CMAC and CCM are serial and do not
  move.
- **`@branchHint` and `@prefetch` were measured and did nothing.** Cold hints
  are kept on the four authentication-failure branches (GCM, CCM, KW,
  ZUC-AEAD) as documentation of intent; on the ECB/CTR tails and a prefetch
  of the streaming input in `ctrXor` the effect was inside the noise (ratios
  0.988–1.015 over seven runs a side), so those were reverted. The hot loops
  have no data-dependent branch to hint at, and every random-access table is
  small enough to stay in L1.
- **SM3: `hashMany` runs 16 messages at a time on AVX-512.** `simd_lanes` is
  now 16 when the target has 512-bit integer vectors (AVX-512F), 8 on AVX2 and
  4 elsewhere; the compression function is unchanged portable `@Vector` code,
  and LLVM lowers the rotates to `vprold` and the three-input XORs to
  `vpternlog`. Per message: 0.66-0.69 µs with 8 lanes → **0.37-0.40 µs** with
  16 (1.76x, medians of alternating runs of two builds that differ only in the
  lane constant), i.e. 8.4x against hashing one message at a time. The
  `SM3 many 1K` benchmark now hashes a fixed 16 messages of 1 KB instead of one
  `simd_lanes` batch, so the row measures the same work on every target.
- **ZUC: `crypt` XORs the keystream in vectors.** Eight 32-bit words at a time
  on AVX2 (four elsewhere): the keystream words are byte-swapped with
  `@byteSwap` on a vector (one `vpshufb`) and XORed with the input read as a
  vector of native-endian words, through `align(1)` pointers because the input
  and output slices may overlap (a `[32]u8` copy makes LLVM scalarise the swap
  into byte-wise loads and `vpinsrd`). The XOR step itself: 1 KB 91.1 → 12.8 ns
  (7.1x), 64 KB 6.5-7.1 → 1.6 µs (4.3x). `crypt` moves 2% (1 KB 2.687 →
  2.623 µs, 64 KB 146.2 → 143.5 µs) because 85% of it is the serial keystream
  generator and 12% `ZUC.init` — the XOR was 3% of the time, not the third the
  estimate assumed. Measured and rejected: pre-shifted S-box tables
  (`T0[x] = S0[x] << 24` …, 36.4 vs 36.8 µs per 4096 words — the generator is
  latency-bound on the `R1` → `L1` → S-box → `R1` chain) and a 32-word group
  (the 16-word unroll already constant-folds every ring-buffer tap).
- **SM2: hand-written field arithmetic (`mul` / `square` / `add` / `sub` /
  `opp`) for both fields.** The fiat-generated `sm2_64.zig` (base field `Fp`)
  and `sm2_scalar_64.zig` (scalar field `Fn`) treat the modulus as four
  arbitrary limbs, and the result was dominated by carry bookkeeping: 278
  instructions for a Montgomery multiplication, 20 stack spills, 24
  `setb`/`movzbl` pairs materialising carries into registers.
  `src/sm2/montgomery.zig` now supplies the five operations the point
  arithmetic spends its time in, specialised to the modulus, and re-exports the
  rest from fiat unchanged (`fp.zig` / `fn.zig` are the two namespaces).

  The **additive operations are written on `u256`s**, which is where most of
  the win was: a limb-wise sum has to materialise every carry into a register
  and pick between the two candidates limb by limb, while a `u256` sum is one
  `add`/`adc` chain with one flag and the choice is four `cmov`s. `add` also
  folds its conditional subtraction into the sum: since `s - m` is
  `s + (2^256 - m)` minus `2^256`, `s + cval` (with `cval = 2^256 - m`) carries
  out exactly when `s >= m`, and when `a + b` overflowed 2^256 the answer is
  that same sum without the carry — comparison and correction are one add.
  `add` 54 → 36 instructions, `Fp` `add` 6.5 → 3.6 ns of latency and 4.3 →
  1.8 ns of throughput; `sub` 47 → 41 instructions, 4.0 → 2.5 ns; `opp` 3.9 →
  1.6 ns. A point doubling makes eighteen of these calls and eight
  multiplications, so this is worth more than anything done to the
  multiplication.

  `mul` is the separate (SOS) form: the full 512-bit product first (four
  schoolbook rows, `u128` sums that LLVM turns into `mulx` + `adc`), then the
  reduction, which `square` shares. `square` builds its 512-bit product as
  `sqr128(lo) + 2·lo·hi + sqr128(hi)·2^128` — 3 + 3 + 4 = 10 multiplies of
  product instead of 16 (LLVM had already CSE'd 6 of the 16, both are 22
  `mulx`), and the reduction's four rounds keep their carry in one register
  instead of propagating it through every higher limb. When `-m^-1 == 1` (the
  base field, `p == -1 mod 2^64`) the round's first multiply is free as well:
  `m * p0 + t[i]` is exactly `t[i] * 2^64`, so the carry is `t[i]`. `mul`
  278 → 204 instructions, `square` 274 → 182, `Fp` `mul` latency 30.7 → 20.9
  ns, `Fn` `mul` 35.6 → 33.4 ns.

  Point arithmetic: `dbl` 300 → 252 → 188.7 ns, `tP` (5-bit wNAF) 96.7 → 80.7
  → 66.3 µs, `mulBase` 14.3 → 13.0 → 11.2 µs, `mulDoubleBasePublic` 152.6 →
  131.3 µs, field inversion `Fp` 9.8 → 8.3 → 5.6 µs / `Fn` 11.3 → 10.3 →
  9.5 µs. End to end (five alternating A/B pairs of `bench` runs, medians):
  `SM2 verify sml` 102.3 → 88.5 µs, `SM2 dec small` 101.8 → 88.8,
  `SM2 enc small` 121.6 → 106.0, `SM2 sign small` 31.7 → 29.1,
  `SM2 sign cache` 22.5 → 20.0, `SM2 key gen` 21.2 → 19.8. Against GmSSL
  3.3.0-dev over both passes: verify 1.8x → 1.4x, sign 0.43x → 0.35x,
  encrypt 2.0x → 1.5x, decrypt 2.0x → 1.4x.

  New test `src/test/sm2_field_test.zig` checks all five operations of both
  fields against the fiat code they replace — 14 boundary values squared
  against each other, 2000 random pairs per field, 500 pairs just below the
  modulus (where `a + b` always carries out of four limbs) — including that
  every result is canonical (`< modulus`).

  Measured and rejected (numbers in `docs/performance.md`): Karatsuba for the
  4×4 product (latency 0.75x, throughput no better), the whole multiplication
  on `u512`/`u513` wide integers (throughput 1.57x), shifts and subtractions
  instead of the multiplies by `p`'s all-ones limbs (no difference — a `mulx`
  is one uop), `sub` in the masked-select shape of `add`, and 128-bit
  reduction rounds.
- **SM2: the fixed-base table of the generator uses signed 6-bit windows.**
  `mulBase` no longer walks 64 windows of 16 unsigned digits (64 mixed
  additions, 64 KB) but 43 windows of 33 entries (43 mixed additions, 90 KB):
  the window digits are signed, `[-32, 31]` with a carry into the next window,
  and the sign is free — it flips `y` through the conditional move the lookup
  already does. So a 6-bit window needs 33 entries instead of 64, and 256 bits
  need 43 windows instead of 64. `mulBase` 20.1 → 14.3 µs (best of 3 × 3000,
  ReleaseFast), which every operation that multiplies the generator pays once:
  `SM2 key gen` 32.9 → 26.0 µs, `SM2 sign small` 45.6 → 38.8 µs, `SM2 verify
  sml` 139 → 136 µs (medians of five alternating A/B pairs of bench runs; the
  verify row is ±20 µs of noise). The recoding is branchless and the table
  build drops from 43 field inversions to 6 (90 KB of table, ~40 KB of stack
  instead of 128 KB). Wider windows were measured and rejected: unsigned 8-bit
  is 15.2 µs at 512 KB, and the per-window scan grows with the digit count.
  An affine table for the *variable-base* wNAF of `tP` was also measured and
  rejected (96.7 → 106.5 µs: the batch inversion of 8 points costs 11.6 µs and
  only 5.8 µs of mixed additions come back).
- **SM2: the public key of a `KeyPair` is stored in affine form.**
  `SM2.toAffine` returns a point with `z = 1`, paying one field inversion, and
  `KeyPair.generate` / `KeyPair.fromPrivateKey` / `publicKeyFromPrivateKey`
  now use it. A scalar multiplication returns Jacobian coordinates, so every
  `Z_A` user hash (one per signature and per verification), SEC1 export and
  key-exchange derivation used to invert again; with `z == 1`
  `affineCoordinates` returns at once. Digest `Z_A` + `e` 10.3 → 1.04 µs,
  `getPublicKeyUncompressed` 9.7 → 0.02 µs, `.sm3`-mode sign 52.7 → 42.5 µs
  and verify 131.3 → 120.7 µs. Key generation pays the inversion once,
  21.1 → 29.1 µs. Points that are already affine (parsed from SEC1 or a
  certificate) and the identity element are returned unchanged. The window
  tables of `mulWindow`/`mulWnaf` stay Jacobian: they are rebuilt per call, so
  normalising them would cost an inversion per call.
- **SM2 field/scalar inversion: Fermat addition chains instead of `divstep`.**
  `common.Field.invert` ran the fiat binary GCD: 741 constant-time `divstep`
  rounds, 15.2 µs for a 256-bit modulus. `FieldParams.inversion_chain` now lets
  a field carry a chain for `a^(m-2)` — the same constant-time shape, but each
  step is a Montgomery square or multiply — and both SM2 fields have one
  (`scripts/gen_invert_chain.py` generates the tables from the modulus).
  `Fp`: 255 squarings + 29 multiplications, 15.2 → 9.7 µs (1.6x); scalar field
  `n`: 255 + 53, 15.1 → 11.8 µs (1.3x). The generic `divstep` path stays for
  fields without a table (SM9). Sign 53.6 → 44.5 µs, verify 137 → 122 µs
  (ReleaseFast, precomputed digest), and every operation that normalises a
  point benefits.
- **`sm2.signature.Signer`: cached `(1 + d)^-1 mod n`.** `sign` computed that
  inversion inside the nonce-retry loop, once per attempt and once per
  message, although `d` never changes. It is hoisted out of the loop, and
  `Signer.init(private_key)` / `signer.sign(...)` / `signer.deinit()` (or
  `zeroize()`) keep it across signatures: 53.6 → ~31 µs per signature after
  the first, the `init` costing one inversion (11.8 µs). `sign` keeps its
  signature and its behaviour. New benchmark row `SM2 sign cache`.
- **Benchmarks: SM2 sign/verify now time a precomputed digest.** `SM2 sign
  small`, `SM2 sign med`, `SM2 verify sml` and `SM2 verify med` pass a 32-byte
  digest with `.precomputed`, the same quantity the GmSSL harness measures
  (`sm2_do_sign(&key, dgst, &sig)`), so the comparison is like for like and
  the timings cover the curve arithmetic only. The hashing they used to include
  — `Z_A = SM3(ENTL_A || ID_A || a || b || x_G || y_G || x_A || y_A)` then
  `e = SM3(Z_A || M)` — moved to two new benchmarks, `SM2 digest sml` and
  `SM2 digest med`.
  *ReleaseFast, small message: sign 70.8 → 53.6 µs, verify 152 → 137 µs — the
  ~18 µs difference is the digest, which the new benchmarks time at 16.6 µs
  (most of it the field inversion that normalises the public key).*
- `docs/performance.md` and `BenchLog.txt` refreshed from the new run; the
  SM2 comparison with GmSSL, Tongsuo and Bouncy Castle now states which side
  hashes the message, and a new subsection breaks gm-zig's own sign
  (41 µs) and verify (125 µs) into their steps, showing why the three
  reference columns have the opposite ordering (their timed sign pays for the
  `(1+d)^-1` inversion — 73.8 µs of GmSSL's 82.8 µs — and the CSPRNG nonce).
  The Phase 4 note claiming `KeyPair` stores its public key in affine form is
  corrected: only a key parsed from SEC1/a certificate is affine, the
  generated one is Jacobian and its `Z_A` pays one inversion.

### Fixed

- **CI, `SM3 many 1K` tripped the benchmark gate at 1.78x because the row's
  unit of work changed, not because the code got slower.** `6abdf56` made the
  row hash a fixed 16 messages of 1 KB instead of one `simd_lanes` batch, so
  that a row means the same thing on AVX-512 and AVX2. The CI runner is an AMD
  EPYC 7763 (Zen 3, AVX2: `simd_lanes` = 8 before and after), so the row now
  does twice the work — 8617 → 15300 ns is 2x of the same ~955 ns per message
  (baseline 8617/8 = 1077 ns, and the rest of the suite ran 0.89-0.92x on the
  same pair of runs, which accounts for the remaining 11%). The row is
  re-baselined in `bench-baseline.json` from the `b44e307` CI artifact with a
  per-row note saying where the number comes from and why; the other 56 rows
  keep the `c8552d7` numbers, so the accepted SM4 shifts are still measured
  against the old target. This is the shift the policy asks for: re-baseline
  in the commit that accepts it.
- **SM4-GCM produced ciphertext and tags no other implementation agrees with.**
  Two independent bugs in `SM4_GCM`, neither visible to a round-trip test:

  1. The data blocks were encrypted under the counters `J_0, J_0+1, ...`
     instead of `inc32(J_0), inc32^2(J_0), ...` (SP 800-38D). `J_0` is also
     what masks the tag, so the keystream that masked the tag was reused for
     the first block of every message — a keystream reuse, not just an
     interop bug.
  2. The GHASH Shoup table was built with the byte's bit order reversed
     (`table[0x80] = H` where GHASH reads `table[0x01] = H`), so every
     product with a non-zero accumulator was wrong.

  Both are fixed and covered by `SM4-GCM: SP 800-38D known answers`, whose
  expected values come from an independent implementation of SP 800-38D over
  OpenSSL's SM4-ECB (that reference's GHASH is in turn checked against the
  NIST AES-GCM vectors), for empty / 20 / 32 / 64-byte messages with and
  without AAD. **Data sealed with 0.4.x's `SM4_GCM` is not decryptable by this
  version** — it was not decryptable by anything else either.

- **CI, the benchmark baseline could not move past an accepted regression.**
  The comparison step failing skipped the step that refreshed the cached
  baseline, so after `c8d1178` (the affine public key, `SM2 key gen`
  22.2 → 37.0 µs) every run compared against the pre-change numbers and the
  `Benchmark regression` job could never go green again on its own — the
  SM2 signer improvement in the same commit (0.68x) was invisible to it.
  The baseline is now `bench-baseline.json` in the repository, captured from
  the CI runner and updated by hand in the commit that accepts a shift, so
  the comparison target is reviewable and cannot go stale silently: the
  document carries the CPU and `$GITHUB_SHA` and the log prints them.
  `perf_check.py` also reports the median ratio across the gated rows
  (a uniform 1.12x is the runner, one row at 1.67x is the code) and tells
  you the `--update` command when a row trips the gate; the CI job uploads
  `bench-current.json` even when the comparison fails, since that artifact
  is what a re-baseline is made from.
- **The `SM4 ECB E/D 1 MB` benchmarks measured the single-block API.** They
  walked the blocks by hand (`SM4.encryptBlock`, 65536 times) instead of
  calling `SM4_ECB.encrypt`, and spent ~4 ms of their 7 ms in the 1 MB
  allocation and the PRNG fill, so a change to the ECB path could not show up
  there at all — the two rows sat at "0.90x" (a regression) while the 64 KB
  rows measured 2x. They now go through `SM4_ECB` like the other rows.
- **CI, the `SM4 ECB E 16B` / `SM4 ECB D 16B` benchmarks measured nothing.**
  Their output buffer never left the function, so LLVM deleted the key
  schedule and the block cipher as dead stores: the profiled function compiled
  to `push %rbp; mov %rsp,%rbp; pop %rbp; ret` (verified in the ReleaseFast
  binary; the two rows even folded into one symbol). The 17 ns the CI baseline
  recorded for them was therefore just the two `Timestamp.now` calls zBench
  wraps around every iteration, against ~110 ns for a real SM4 block — the 1K
  row, 7029 ns for 64 blocks, says as much. The benchmark job then failed with
  `SM4 ECB E 16B: 1.67x (17 ns -> 24 ns)` when the runner moved to a slightly
  slower `clock_gettime` path, while the entire rest of the suite came in
  20-30% faster on the new machine. Both benchmarks now pass their output to
  `std.mem.doNotOptimizeAway` and measure ~310 ns (key schedule + one block).
- **`scripts/perf_check.py`: rows below a timer floor are no longer gated.**
  `--min-ns` (default 100) prints a row with `(n/a: below the timer floor)`
  instead of comparing it: at that scale the mean is zBench's own clock reads
  and the ratio between two runs is a property of the runner's vDSO, not of
  the code. `bench --json` now also records the CPU it ran on, so
  `perf_check.py` warns when the baseline and the current run came from
  different machines (CI's `ubuntu-latest` is a pool of models; `--cpu-strict`
  turns that warning into a failure).
- **SM2 signature with a digest `>= n`.** A digest is uniform over 2^256 and
  is not always a canonical scalar (`>= n`, about one in 2^32). `sign` treated
  that as a bad nonce and retried forever, and `verify` returned `false` for a
  valid signature. GM/T 0003.2 computes `r = (e + x1) mod n`, so the digest is
  now reduced mod `n` (`sm2.scalar.Scalar.reduce32`), as GmSSL does.
- **SM2 signatures for `d = n - 1`.** `1 + d = 0 mod n` has no inverse, so no
  signature exists; `sign` looped on `s = 0` forever. Both `sign` and
  `Signer.init` now return `error.InvalidKey` (added to `SignError` and to
  `x509.Error` for the certificate/CSR builders).
- **CI, `scripts/security_lint.sh`**: the "randomness goes through
  `src/random.zig`" check reported a false positive on the Linux runner for a
  file that does import it. `code_lines | grep -q` lets `grep` exit on the
  first match and sends SIGPIPE (141) to the upstream `awk`; under
  `set -o pipefail` that becomes the pipeline status, so the `if !` fired on
  the case it is supposed to accept. The matches are captured into a variable
  now, like the other checks in the script.
- **CI, Windows tests**: `.gitattributes` keeps every text file LF on all
  platforms and leaves `src/test/data` completely alone. The PKCS#8 fixture is
  compared byte-for-byte against the encoder output, and a CRLF checkout made
  `expectEqualStrings` fail on `\r\n` vs `\n`.
- **CI, `zig build valgrind`**: the leak-check binary is now built for baseline
  x86-64 instead of the host CPU. On the AMD EPYC 9V45 runners (znver5) a
  native build lowered `@bitReverse(u128)` in `SM4_GCM.blockToPoly` to
  `vgf2p8affineqb` (GFNI) and used AVX-512 across the binary; valgrind does not
  emulate either, so the guest died with SIGILL before the leak checker ran.

## [0.4.0] - 2026-12-18

Phase 4 of `ROADMAP.md`: performance. Every change below is portable Zig — no
assembly, no target intrinsics — and each one is measured against the previous
release in [docs/performance.md](docs/performance.md).

### Changed

- **SM9 pairing (`sm9/pairing_bn.zig`)**: the Miller loop keeps the running
  point in Jacobian coordinates on the twist instead of the affine `Fp12`
  curve, and multiplies by sparse line functions (three non-zero `Fp2`
  coefficients out of twelve, 13 `Fp2` multiplications instead of 18). Both
  remove a field inversion per loop bit. The old all-`Fp12` implementation is
  kept as a test oracle: the two produce the identical pairing. `f12Pow` now
  uses constant-time 4-bit windows (334 `Fp12` products instead of 512). The
  pairing is now 0.28x of GmSSL's time (i.e. ~3.6x faster).
  *ReleaseFast: pairing 8.99 → 2.09 ms, key extract 531 → 50 us, sign 15.2 →
  4.0 ms, verify 26.8 → 5.7 ms, encrypt 14.7 → 3.8 ms, decrypt 9.9 → 2.1 ms.*
- **SM9 `bn.zig`**: `montMul` is an unrolled CIOS loop with a branchless final
  subtraction; `f4Mul`/`f4ByV` multiply by `u`/`v` with a swap and a doubling
  instead of a full product (`f2MulU`, `f4ByV`); the group laws use
  doublings/triplings in place of field multiplications by 2/3/4/8. The
  fixed-base comb tables for `P1`/`P2` — dead code until now — are exported as
  `g1MulFixed`/`g2MulFixed` with a constant-time table scan, and the SM9
  operations use them where the base is the generator. The one-time table build
  uses an atomic spin lock (`std.Thread.Mutex` is gone in Zig 0.17).
- **SM2 (`sm2/group.zig`, `sm2/keypair.zig`)**: `affineCoordinates` skips the
  inversion when `z == 1`; the constant-time window table and the public wNAF
  table stay in Jacobian coordinates (normalising them costs a 15 us field
  inversion, more than the extra multiplications); the doubling computes
  `3(X-Z²)(X+Z²)` with additions instead of a field multiplication by 3;
  `KeyPair` stores the public key in affine form once so that the `Z_A` hash
  of every later `sign`/`verify` is inversion-free.
  *ReleaseFast: verify 225 → 160 us, encrypt 210 → 164 us, decrypt 184 →
  125 us.*
- **SM4-GCM (`sm4.zig`)**: the 4-bit Shoup GHASH table became an 8-bit table
  plus a compile-time reduction table for the eight bits a byte shift pushes
  out of the register — one reduction lookup and one table lookup per byte
  instead of four `mulX` calls and a lookup per nibble. `SM4_GCM.table` is now
  `[256]u128`.
  *ReleaseFast: GCM 64 KB 1.28 → 0.81 ms, 1 KB 20.3 → 13.2 us (~1.55x).*
- **ZUC (`zuc.zig`)**: `generateKeystream` keeps the LFSR, `R1` and `R2` in
  locals for the whole batch and steps the LFSR as a ring buffer, so nothing is
  shifted per word; groups of 16 words return the ring to its starting
  alignment, which makes every tap index a compile-time constant. `crypt` XORs
  whole words instead of bytes.
  *ReleaseFast: crypt 64 KB 192 → 174 us, keystream 1.38 → 1.12 us.*

### Added

- **`sm3.hashMany` / `sm3.simd_lanes`**: multi-buffer SM3 — many equal-length
  messages hashed with one vectorised compression function
  (`@Vector(simd_lanes, u32)`). The lane count is chosen at compile time from
  the target's CPU features: 8 lanes with AVX2, 4 otherwise (SSE2, NEON, WASM
  `v128`). Eight 1 KB messages take 6.4 us instead of 28.4 us (4.4x).
- **Interoperability benchmarks**: `scripts/bench_tongsuo_all.c` (Tongsuo
  8.5.0 / OpenSSL 3.5.4 EVP) and `scripts/bench_bouncycastle/BenchGM.java`
  (Bouncy Castle 1.67 lightweight API) measure the same operations and
  iteration counts as `scripts/bench_gmssl_all.c`; the numbers are tabulated in
  [docs/performance.md](docs/performance.md).
- Benchmark `SM3 many 1K` for the multi-buffer path.

### Notes

- Simultaneous double-base multiplication for SM2 verification was evaluated
  and **not** adopted: the fixed-base comb already produces `s*G` with no
  doublings at all, so an interleaved wNAF chain would give back the 256
  doublings of `t*P` but add ~43 mixed additions for `G`; measured slower.
  `mulDoubleBasePublic` documents this.
- SIMD is done with Zig's portable `@Vector`; target intrinsics (CLMUL GHASH,
  AVX2/NEON SM4 block batches) are not used, so the code builds and runs on
  every target the test matrix covers.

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

[Unreleased]: https://github.com/zhaozg/gm-zig/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/zhaozg/gm-zig/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/zhaozg/gm-zig/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zhaozg/gm-zig/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zhaozg/gm-zig/releases/tag/v0.1.0
