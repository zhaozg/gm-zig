# Performance

Measured on macOS x86_64 with:

- CPU: Intel Core i7-1068NG7 @ 2.30 GHz (4 cores)
- RAM: 16 GiB
- Zig: **0.17.1**
- Mode: `ReleaseFast`
- Benchmark harness: zBench 0.15.0

Full run:

```bash
zig build bench -Doptimize=ReleaseFast > BenchLog.txt
```

The latest run is recorded in [`../BenchLog.txt`](../BenchLog.txt). Because the
0.17 build system no longer forwards `--` arguments to the benchmark step,
pass filters directly to the installed binary:

```bash
./zig-out/bin/bench --filter SM9
./zig-out/bin/bench --list
```

## Zig 0.16 → 0.17 comparison

The previous committed `BenchLog.txt` was produced on Zig 0.16.0 with zBench
0.13.0. The migration changed build/dependency selection and removed the 0.16
compatibility branches; no SM2/SM3/SM4/SM9/ZUC algorithm code was changed.
Two full runs on 0.17.1 were compared with that baseline (time ratio =
0.17.1 / 0.16.0):

| Group | Benchmarks | Ratio range | Observation |
|---|---:|---:|---|
| SM3 | 5 | 1.06–1.24x | ~10% slower on 0.17.1 |
| SM4 | 19 | 0.79–1.24x | mixed; most results ~1.00–1.18x |
| ZUC | 8 | 0.93–1.53x | noisy; 1K/64K crypt ~1.10–1.32x |
| SM2 | 9 | **0.50–0.69x** | **~30–50% faster** on 0.17.1 |
| SM9 | 6 | 1.05–1.25x | ~5–20% slower on 0.17.1 |

The SM2 improvement was consistent across both 0.17.1 runs and every SM2
benchmark. Since the SM2 source was unchanged, this is attributed to Zig 0.17
codegen for the 64-bit fiat field/point code. SM3 and SM9 use 32-bit and
256-bit integer paths respectively, which did not benefit from the same
codegen change. The benchmark harness also changed from zBench 0.13 to 0.15,
so small deltas are not pure compiler effects.

Selected current numbers (second 0.17.1 run):

| Operation | Time |
|---|---:|
| SM3 64 B / 1 KB / 64 KB / 1 MB | 0.469 µs / 3.85 µs / 227 µs / 4.04 ms |
| SM4 ECB encrypt 1 KB / 64 KB / 1 MB | 8.17 µs / 511 µs / 8.50 ms |
| ZUC crypt 1 KB / 64 KB / 1 MB | 4.13 µs / 243 µs / 4.63 ms |
| SM2 keygen / sign / verify | 26.1 µs / 78.2 µs / 228 µs |
| SM2 encrypt / decrypt (small) | 238 µs / 184 µs |
| SM9 pairing | 10.12 ms |
| SM9 key extract | 0.407 ms |
| SM9 sign / verify | 11.41 ms / 27.73 ms |
| SM9 encrypt / decrypt (32 B) | 11.95 ms / 10.66 ms |

## Comparison with GmSSL 3.3.0-dev

GmSSL `3.3.0-dev.1183` was benchmarked with the C harnesses in `scripts/` on the
same machine.

### SM9

| Operation | GmSSL | gm-zig | gm-zig / GmSSL |
|---|---:|---:|---:|
| pairing | 7.5 ms | 10.12 ms | 1.35x |
| key extraction | 0.135 ms | 0.407 ms | 3.0x |
| sign | 11.4 ms | 11.41 ms | 1.00x |
| verify | 20.6 ms | 27.73 ms | 1.35x |
| encrypt (32 B) | 12.3 ms | 11.95 ms | 0.97x |
| decrypt (32 B) | 7.5 ms | 10.66 ms | 1.42x |

### SM3 / SM4 / ZUC

| Operation | GmSSL | gm-zig | gm-zig / GmSSL |
|---|---:|---:|---:|
| SM3 64 B | 0.530 µs | 0.469 µs | 0.88x |
| SM3 1 KB | 4.23 µs | 3.85 µs | 0.91x |
| SM3 64 KB | 254.8 µs | 227.4 µs | 0.89x |
| SM3 1 MB | 4.36 ms | 4.04 ms | 0.93x |
| SM4 ECB encrypt 1 KB | 6.94 µs | 8.17 µs | 1.18x |
| SM4 ECB encrypt 64 KB | 451.9 µs | 511.4 µs | 1.13x |
| SM4 ECB encrypt 1 MB | 7.14 ms | 8.50 ms | 1.19x |
| ZUC crypt 1 KB | 2.67 µs | 4.13 µs | 1.54x |
| ZUC crypt 64 KB | 148.8 µs | 243.0 µs | 1.63x |

### SM2

| Operation | GmSSL | gm-zig | gm-zig / GmSSL |
|---|---:|---:|---:|
| key generation | 7.86 µs | 26.1 µs | 3.3x |
| sign | 85.0 µs | 78.2 µs | 0.92x |
| verify | 66.9 µs | 228 µs | 3.4x |
| encrypt (32 B) | 72.4 µs | 238 µs | 3.3x |
| decrypt (32 B) | 60.3 µs | 184 µs | 3.1x |

SM2's GmSSL harness signs/verifies a precomputed digest, while gm-zig's
benchmark also computes the SM3 user hash, so the sign/verify ratio is slightly
inflated. The source of the remaining gap is the absence of a GmSSL-style
windowed/endomorphism/assembly scalar-multiplication backend.

## Phase 3 optimizations (v0.3.0)

### SM4 GCM: 4-bit Shoup GHASH table

The bit-at-a-time GF(2^128) multiply was replaced by a 4-bit Shoup table built
from `H = E_K(0)` in `SM4_GCM.init` (`src/sm4.zig`). Field elements are kept as
`u128` in polynomial representation, so each nibble costs four shifts and one
table XOR instead of 128 byte-wise iterations over 16-byte blocks. No CLMUL is
required, so the win applies on every target.

| Benchmark | before | after | speed-up |
|---|---:|---:|---:|
| SM4 GCM seal 64 KB | 4.94 ms | 1.24 ms | **~4.0x** |
| SM4 GCM seal 1 KB | ~105 µs | 21.0 µs | **~5.0x** |

The GHASH result is unchanged — the existing GM/T and SP 800-38D vectors in
`src/test/sm4_test.zig` still pass, plus the new table-driven checks in
`src/test/sm4_modes_test.zig`.

### New primitives (v0.3.0)

| Benchmark | time/run |
|---|---:|
| SM4 CCM seal 1 KB (16-byte tag) | 17.2 µs |
| SM4 CMAC 1 KB | 8.7 µs |
| SM4 key wrap 32 B (RFC 3394) | 3.2 µs |
| SM3 CMAC 1 KB | 3.9 µs |
| PBKDF2-HMAC-SM3, 4096 iterations, 32 B | 3.82 ms (~0.93 µs/iteration) |

## Optimization history

SM9 and SM2 performance was improved substantially before the Zig 0.17
migration:

### SM9

1. Fp inverse changed from Fermat exponentiation to binary extended Euclid.
2. Fp multiplication changed to a 4×64 Montgomery multiplier, keeping the
   public `u256` representation normal.
3. Frobenius changed from a 256-bit Fp12 exponentiation to precomputed diagonal
   factors.
4. G1/G2 scalar multiplication changed from affine to Jacobian coordinates.
5. Fp add/sub replaced `u512` division with carry/borrow checks.
6. Fixed-base 4-bit comb tables for P1/P2 remove all doublings from generator
   multiplication.
7. Mod-N inverse uses binary extended Euclid.

These reduced SM9 pairing from ~1.15 s to ~10 ms and key extraction from
~330 ms to ~0.4 ms.

### SM2

- Fixed-base 4-bit comb table for `G` (64 mixed additions for `kG`).
- 4-bit window with mixed addition and batch inversion for arbitrary points.
- 5-bit wNAF for public-scalar verification.
- Specialized Jacobian doubling for `a = -3`.

## Reproducing the GmSSL comparisons

```bash
cc -O3 -I ~/work/Crypto/GmSSL/include scripts/bench_sm9_gmssl.c \
  -L ~/work/Crypto/GmSSL/build/bin -lgmssl \
  -Wl,-rpath,$HOME/work/Crypto/GmSSL/build/bin -o /tmp/bench_gmssl_sm9
/tmp/bench_gmssl_sm9

cc -O3 -I ~/work/Crypto/GmSSL/include scripts/bench_gmssl_all.c \
  -L ~/work/Crypto/GmSSL/build/bin -lgmssl \
  -Wl,-rpath,$HOME/work/Crypto/GmSSL/build/bin -o /tmp/bench_gmssl_all
/tmp/bench_gmssl_all
```

These numbers are machine- and commit-specific and include run-to-run
variance.

## Performance regression detection

`./zig-out/bin/bench --json` prints one compact JSON document with every
benchmark's statistics (no raw sample arrays), which is what CI compares:

```bash
zig build -Doptimize=ReleaseFast
./zig-out/bin/bench --json > bench-current.json
python3 scripts/perf_check.py --current bench-current.json \
    --baseline bench-baseline.json --threshold 1.5
```

- `scripts/perf_check.py` compares the `mean` and `p75` of each benchmark against
  the baseline and exits non-zero when the worse of the two ratios exceeds
  `--threshold` (default 1.5x). Faster results are reported but do not fail.
- The CI `benchmark` job keeps the baseline in the GitHub Actions cache, keyed
  by runner OS, and refreshes it after every push to `main`, so comparisons are
  always between runs on the same machine class.
- `--update bench-baseline.json` writes the current run as the new baseline
  (useful after an intentional optimisation).
- Seed a local baseline with `perf_check.py --bench ./zig-out/bin/bench --update
  /tmp/baseline.json` if you want to bisect a regression by hand.

The full suite (50 benchmarks, ~100 s) runs in CI; for a quick check use a
filter, e.g. `./zig-out/bin/bench --json --filter SM4`.
