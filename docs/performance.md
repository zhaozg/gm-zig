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

Selected current numbers (the run recorded in `BenchLog.txt`; SM2 sign/verify
time a precomputed 32-byte digest, see the GmSSL comparison below):

| Operation | Time |
|---|---:|
| SM3 64 B / 1 KB / 64 KB / 1 MB | 0.419 µs / 3.42 µs / 207 µs / 3.17 ms |
| SM3 `hashMany`, 16 × 1 KB | 8.03 µs (0.50 µs per message) |
| SM4 ECB encrypt 1 KB / 64 KB / 1 MB | 3.84 µs / 210 µs / 3.45 ms |
| SM4 CTR encrypt 1 KB / 64 KB | 3.97 µs / 241 µs |
| SM4-GCM seal 1 KB / 64 KB | 6.57 µs / 296 µs |
| ZUC crypt 1 KB / 64 KB / 1 MB | 3.33 µs / 173 µs / 2.76 ms |
| SM2 keygen / sign / verify | 20.4 µs / 29.2 µs / 90.9 µs |
| SM2 sign through a `Signer` (cached `(1 + d)^-1`) | 20.0 µs |
| SM2 digest (small message) | 1.08 µs |
| SM2 encrypt / decrypt (small) | 106 µs / 86.4 µs |
| SM9 pairing | 2.07 ms |
| SM9 key extract | 0.049 ms |
| SM9 sign / verify | 3.97 ms / 5.63 ms |
| SM9 encrypt / decrypt (32 B) | 3.50 ms / 2.12 ms |

SM2 key generation includes the one field inversion that puts the public key in
affine form (`SM2.toAffine`), and the SM2 digest row is the `Z_A` user hash
plus `e = SM3(Z_A || M)` on a public key that is already affine — see
[SM2: a normalised public key](#sm2-a-normalised-public-key).

## Comparison with GmSSL 3.3.0-dev

GmSSL `3.3.0-dev.1183` was benchmarked with the C harnesses in `scripts/` on the
same machine. The gm-zig column is the v0.4.0 ReleaseFast run.

### SM9

| Operation | GmSSL | gm-zig | gm-zig / GmSSL |
|---|---:|---:|---:|
| pairing | 7.5 ms | 2.09 ms | **0.28x** |
| key extraction | 0.135 ms | 0.050 ms | **0.37x** |
| sign | 11.4 ms | 4.00 ms | **0.35x** |
| verify | 20.6 ms | 5.71 ms | **0.28x** |
| encrypt (32 B) | 12.3 ms | 3.82 ms | **0.31x** |
| decrypt (32 B) | 7.5 ms | 2.15 ms | **0.29x** |

### SM3 / SM4 / ZUC

| Operation | GmSSL | gm-zig | gm-zig / GmSSL |
|---|---:|---:|---:|
| SM3 64 B | 0.530 µs | 0.44 µs | 0.83x |
| SM3 1 KB | 4.23 µs | 3.50 µs | 0.83x |
| SM3 64 KB | 254.8 µs | 199.8 µs | 0.78x |
| SM3 1 MB | 4.36 ms | 3.15 ms | 0.72x |
| SM4 ECB encrypt 1 KB | 6.94 µs | 7.30 µs | 1.05x |
| SM4 ECB encrypt 64 KB | 451.9 µs | 438.6 µs | 0.97x |
| SM4 ECB encrypt 1 MB | 7.14 ms | 7.00 ms | 0.98x |
| ZUC crypt 1 KB | 2.67 µs | 3.42 µs | 1.28x |
| ZUC crypt 64 KB | 148.8 µs | 173.6 µs | 1.17x |

### SM2

| Operation | GmSSL | gm-zig | gm-zig / GmSSL |
|---|---:|---:|---:|
| key generation | 7.86 µs | 19.3 µs | 2.5x |
| sign | 85.0 µs | 29.6 µs | **0.35x** |
| sign through a `Signer` | 85.0 µs | 19.6 µs | **0.23x** |
| verify | 66.9 µs | 90.6 µs | 1.4x |
| encrypt (32 B) | 72.4 µs | 112 µs | 1.5x |
| decrypt (32 B) | 60.3 µs | 85.0 µs | 1.4x |

All six rows moved with the last three changes: the
[signed 6-bit generator window](#sm2-signed-6-bit-windows-for-the-generator)
(scalar multiplications of `G`), then the
[hand-written field arithmetic](#sm2-hand-written-montgomery-arithmetic-for-both-fields)
(every field operation, so encrypt/decrypt too).

Both sides sign and verify a precomputed 32-byte digest: the GmSSL harness
calls `sm2_do_sign(&key, dgst, &sig)` with a fixed `dgst`, and gm-zig's
benchmarks use `.precomputed`, so the sign/verify rows compare like for like.
The SM3 step that turns a message into that digest — `Z_A`, then
`e = SM3(Z_A || M)` — has its own benchmarks (`SM2 digest sml` / `SM2 digest
med`): 1.04 µs, because the public key is already affine (0.9 µs for `Z_A`
plus 0.2 µs for `e`; see [SM2: a normalised public
key](#sm2-a-normalised-public-key)). A caller signing the message directly
therefore pays sign + digest (32 µs) and verify + digest (103 µs) — the hashing
is below the noise of the curve arithmetic. The remaining verify/encrypt/decrypt
gap is the field arithmetic: GmSSL uses `mulx`/`adcx`/`adox` assembly, while
gm-zig's `mul` is portable Zig (`src/sm2/montgomery.zig`) that LLVM lowers to
`mulx` + `adc` without the dual carry chains the assembly gets. SM2 key
generation in gm-zig is the fixed-base comb (11.2 µs) plus the one field
inversion that normalises the public key (5.6 µs) plus the CSPRNG (0.5 µs,
`std.Io.random` is buffered — an earlier revision of this page blamed 18 µs on
it, which does not reproduce: `SM2.scalar.random` measures 453 ns for the 48
bytes it draws). That inversion is what makes the digest row 1 µs instead of
6 µs — the same single inversion, moved from every signature to the
once-per-key generation.

One caveat on the verify row: `SM2 verify sml` and `SM2 verify med` do
identical work (the digest is precomputed), yet differ by up to ~10% between
runs — that spread is this machine's noise floor, and the same applies to
`SM2 dec small`/`dec med`.

### Why sign is faster than verify here — and not in the reference columns

The algorithm makes signing the cheaper direction: `sign` is one scalar
multiplication (`kG`) plus a mod-n inverse, `verify` is `sG + tP` — two scalar
multiplications and an addition. gm-zig follows that ordering (44.5 µs vs
122 µs). The three reference columns do not: all three compute the
`(1+d)^-1` inversion and draw the CSPRNG nonce inside the timed sign, and that
fixed cost exceeds verify's extra curve work. Measured in a C program linked
against the same GmSSL build on this machine, `sm2_do_sign` is 82.8 µs, of
which 73.8 µs is the `(1+d)^-1 mod n` inversion
(`sm2_z256_modn_mont_inv`, a Fermat exponentiation to `n-2` in Montgomery
form); `kG` is 7.1 µs and `sG + tP + get_xy` is 62.2 µs (`sm2_do_verify`
64.7 µs). So GmSSL's sign is not slow at the curve, it is slow at one scalar
inversion — the same step that costs gm-zig 9.5 µs (Fermat addition chain,
see below). Tongsuo's `sm2_sign` does the same two steps per signature
(`ossl_ec_group_do_inverse_ord` and `BN_priv_rand_range_ex`).

Cost breakdown of gm-zig's own two paths (ReleaseFast, best of 3 runs of 3000):

| step | sign | verify |
|---|---:|---:|
| CSPRNG nonce `k` | 0.4 µs | — |
| `kG` / `sG` (fixed-base comb, no doublings) | 11.2 µs | 11.2 µs |
| `tP` (5-bit wNAF, variable base) | — | 66.3 µs |
| `affineCoordinates` (field inversion) | — | 5.6 µs |
| `(1+d)^-1` mod n | 9.5 µs | — |
| scalar mul/add | 0.1 µs | — |
| **measured `sign` / `verify`** | **29.6 µs** | **90.6 µs** |

The `kG`/`sG` row is the signed 6-bit window of
[SM2: signed 6-bit windows for the generator](#sm2-signed-6-bit-windows-for-the-generator)
(20.3 / 17.9 µs before it, 14.3 µs before the field work below); the field
arithmetic behind `affineCoordinates`, `tP` and `(1+d)^-1` is
[SM2: hand-written Montgomery arithmetic](#sm2-hand-written-montgomery-arithmetic-for-both-fields)
(inversions 9.8 / 11.3 µs before it, `tP` 96.7 µs).

Verify is 3x sign rather than the textbook 2x because only the generator
gets a comb: `kG` and `sG` are one table walk each, while `t·P` needs the
256-doubling wNAF chain. Sign's inversions were ~21 µs of its 41 µs — and the
bigger of the two, `(1+d)^-1`, does not depend on the message at all, which is
what `Signer` caches. What is left of the sign/verify gap against GmSSL is the
field arithmetic: a field inversion now costs the same 5.6 µs as in
`sm2_z256.c` (it was 8.3 µs two changes ago), and the remaining difference is
instruction count — GmSSL's assembly gets `adcx`/`adox`'s two carry chains,
`src/sm2/montgomery.zig` is portable Zig that gets `mulx` + `adc`.

### SM2: Fermat addition chains, and a cached `(1 + d)^-1`

`common.Field.invert` was the fiat `divstep` binary GCD: 741 constant-time
rounds per inversion, 15.2 µs for a 256-bit modulus. A field can now carry a
Fermat addition chain instead (`FieldParams.inversion_chain`, evaluated by
`Field.invertChain`): `a^(m-2)` is a fixed sequence of squarings and
multiplications, so it is constant time as well, but every step is a plain
Montgomery square or multiply instead of a divstep round.

| inversion | chain | squarings + multiplies | before | after | speed-up |
|---|---|---:|---:|---:|---:|
| `Fp` (`p - 2`, dense in one bits) | all-ones windows, up to 16 bits | 255 + 29 | 15.2 µs | 9.7 µs | **1.6x** |
| `n` (`n - 2`, random-looking below bit 128) | all-ones windows, up to 11 bits | 255 + 53 | 15.1 µs | 11.8 µs | **1.3x** |

`scripts/gen_invert_chain.py` generates the tables: it splits `m - 2` into
windows under a cost model of the measured square (27 ns) and multiply (38 ns)
times, building the window table cheaply (one square and one multiply per
all-ones width), and checks in exact arithmetic that the chain multiplies out
to `m - 2` before printing it. The 256 squarings are the floor — one per
exponent bit — so the remaining headroom is a handful of multiplications; the
generic `divstep` path is kept for fields without a table (SM9's fields).

`sign` also solved for `(1 + d)^-1 mod n` inside the nonce-retry loop, i.e.
once per signature attempt, although `d` does not change between retries or
between messages. It is hoisted out of the loop, and `signature.Signer`
(`Signer.init(private_key)`, `signer.sign(...)`, `signer.deinit()`) keeps it
for keys that sign more than once:

| Operation | before | after | with a `Signer` |
|---|---:|---:|---:|
| sign (precomputed digest) | 53.6 µs | 43.1–44.5 µs | **30–32 µs** |
| verify (precomputed digest) | 136.5 µs | 122 µs | — |
| digest (small message) | 16.6 µs | 10.3 µs → 1.04 µs | — |
| encrypt / decrypt (32 B) | 160 / 123 µs | 146 / 120 µs | — |

`Signer.init` costs one inversion (9.5 µs), so it pays for itself from the
second signature on. `signature.sign` keeps its signature and behaviour, and
now reduces the digest mod `n` (a hash exceeds `n` about once in 2^32; signing
such a digest used to retry the nonce forever, verifying it returned `false`),
and rejects `d = n - 1`, where `1 + d = 0` has no inverse (it used to loop).

### SM2: a normalised public key

A scalar multiplication returns Jacobian coordinates, so the public key a
`KeyPair` holds had a `z` that was neither `0` nor `1`. Everything that needs
its affine coordinates — the `Z_A` user hash of GM/T 0003.2 in every signature
and verification, SEC1 export, the key-exchange derivation — then paid a field
inversion each time. `SM2.toAffine` returns the same point with `z = 1`, paying
that inversion once, and `KeyPair.generate` / `KeyPair.fromPrivateKey` /
`publicKeyFromPrivateKey` now store their result that way. A point that is
already affine (one parsed from SEC1 or a certificate) or the identity element
is returned unchanged, so nothing is inverted twice.

| Operation | before | after | speed-up |
|---|---:|---:|---:|
| `SM2.toAffine` at key generation | — | +9.7 µs | keygen 21.1 → 29.1 µs |
| digest `Z_A` + `e` (small message) | 10.3 µs | **1.04 µs** | **9.9x** |
| `sign`, `.sm3` mode (message → signature) | 52.7 µs | **42.5 µs** | 1.24x |
| `verify`, `.sm3` mode | 131.3 µs | **120.7 µs** | 1.09x |
| `getPublicKeyUncompressed` | 9.7 µs | **0.02 µs** | 480x |

The inversion is unchanged in cost (~9.7 µs at the time of that change, 8.3 µs
after the first field-arithmetic pass, 5.6 µs now); what changed is that it is
paid once per key instead of once per operation. Measured on the same key with
the `.sm3` path, where the digest is part of the timed operation; the
precomputed-digest benchmarks (`SM2 sign small`, `SM2 verify sml`) never
touched the public key's `z` and are unchanged.

Two things deliberately stay Jacobian: the window/comb tables of
`mulWindow`/`mulWnaf` and `verify`'s `tP` chain, where the table is built
per call — normalising it would cost an inversion per call to save a handful
of multiplications. Only the long-lived public key is worth normalising,
because it is reused.

## Comparison with Tongsuo 8.5.0 (OpenSSL 3.5.4) and Bouncy Castle 1.67

`scripts/bench_tongsuo_all.c` and `scripts/bench_bouncycastle/BenchGM.java`
measure the same operations as the GmSSL harness. Tongsuo is timed through the
EVP API (one context per operation, as applications use it), Bouncy Castle
through its lightweight API with a warmed-up JIT.

| Operation | Tongsuo 8.5.0 | Bouncy Castle 1.67 | gm-zig 0.4.0 |
|---|---:|---:|---:|
| SM3 64 B | 0.82 µs | 2.40 µs | 0.44 µs |
| SM3 1 KB | 4.36 µs | 5.87 µs | 3.50 µs |
| SM3 64 KB | 225.7 µs | 328.0 µs | 199.8 µs |
| SM4 ECB encrypt 1 KB | 9.52 µs | 12.6 µs | 7.30 µs |
| SM4 ECB encrypt 64 KB | 554.7 µs | 762.6 µs | 438.6 µs |
| SM4-GCM seal 1 KB | 10.4 µs | — | 13.2 µs |
| SM4-GCM seal 64 KB | 647.7 µs | — | 813.1 µs |
| SM2 key generation | 400 µs | 570 µs | 21.2 µs |
| SM2 sign | 415 µs | 1.04 ms | 53.6 µs |
| SM2 verify | 345 µs | 748 µs | 137 µs |
| SM2 encrypt (32 B) | 812 µs | 1.72 ms | 160 µs |
| SM2 decrypt (32 B) | 425 µs | 1.20 ms | 123 µs |

The gm-zig column is the v0.4.0 release, kept as the record of that comparison;
the current numbers are in the tables above (SM2 key generation 29.1 µs, sign
43.1 µs, verify 123 µs, encrypt 146 µs, decrypt 120 µs). Tongsuo's SM2 numbers
include the EVP context setup per operation and its generic EC path; its
harness hands its 32-byte buffer to `EVP_PKEY_sign`, so it too signs a
precomputed digest and the sign/verify rows are directly comparable. Bouncy
Castle's `SM2Signer` hashes the message inside the timed region, so its
sign/verify compare against gm-zig sign + digest (43 µs) and verify + digest
(123 µs). Tongsuo's GCM (AESNI-free GHASH over `u128`) is faster than the
portable Shoup table here, and its SM4 block function is assembly.

## Phase 4 optimizations (v0.4.0)

Every number below is `zig build bench -Doptimize=ReleaseFast` on the machine
above, `mean` over a full run. Run-to-run variance on this laptop is around
±15%, so the speed-up column is the reliable part, not the absolute value.

### SM9: Jacobian Miller loop, sparse lines, comb tables, CIOS Montgomery

The pairing used to evaluate every line function in `Fp12` and keep the running
point in affine coordinates, which costs one `Fp12`/`Fp2` inversion per loop
bit — and a field inversion (`bn.inv`, binary extended Euclid) costs ~3 µs
against ~56 ns for a field multiplication. The loop now

- stays on the twist `E'(Fp2): y^2 = x^3 + 5u` in Jacobian coordinates,
- multiplies by sparse line functions: a line evaluated at `P in G1` has only
  three non-zero `Fp2` coefficients (`w^0`, `w^-1`, `w^-3`), so the product
  costs 13 `Fp2` multiplications instead of 18,
- reuses the doubling/addition intermediates for the line coefficients, and
- relies on the twist normalisation being free: `N | p^4 - p^2 + 1`, so
  `p^2 - 1` divides the final exponent and every `Fp2*` factor dies there.

The old implementation is kept as `pairingReference` and the test asserts the
two produce the identical pairing value, so the speed-up is checked against the
previous definition rather than against itself.

On the field side: `montMul` is an unrolled CIOS loop with a branchless final
subtraction; `f4Mul` and `f4ByV` multiply by `u`/`v` with a coefficient swap
and one doubling; the group laws use doublings/triplings instead of field
multiplications by 2/3/4/8; and the fixed-base comb tables for `P1`/`P2` (dead
code since Phase 3) are used with a constant-time table scan wherever the base
is the generator. `f12Pow` uses constant-time 4-bit windows (334 `Fp12`
products instead of 512).

| Operation | before | after | speed-up |
|---|---:|---:|---:|
| pairing | 10.15 ms | 2.09 ms | **4.9x** |
| key extraction | 539.6 µs | 49.9 µs | **10.8x** |
| sign | 15.5 ms | 4.00 ms | **3.9x** |
| verify | 26.2 ms | 5.71 ms | **4.6x** |
| encrypt (32 B) | 15.0 ms | 3.82 ms | **3.9x** |
| decrypt (32 B) | 9.33 ms | 2.15 ms | **4.3x** |

### SM2: inversion-free window tables

`affineCoordinates` now skips the inversion when `z == 1`; the constant-time
window table and the public wNAF table are kept in Jacobian coordinates,
because normalising them costs a 15 µs field inversion — more than the extra
multiplications the un-normalised additions cost; and the doubling computes
`3(X-Z²)(X+Z²)` with additions. (`affineCoordinates` also returns at once for a
point whose `z` is one; since `KeyPair` normalises its public key with
`SM2.toAffine`, and a key parsed from SEC1 or a certificate is affine to begin
with, the `Z_A` user hash of a signature costs no inversion — see
[SM2: a normalised public key](#sm2-a-normalised-public-key).)

| Operation | before | after | speed-up |
|---|---:|---:|---:|
| verify | 225 µs | 160 µs | **1.4x** |
| encrypt (32 B) | 210 µs | 164 µs | **1.3x** |
| decrypt (32 B) | 184 µs | 125 µs | **1.5x** |
| sign | 71.6 µs | 71.8 µs | 1.0x |

Simultaneous double-base multiplication for verification was measured and
rejected: the fixed-base comb gives `s*G` without a single doubling, so an
interleaved wNAF chain would save the 256 doublings of `t*P` but add ~43 mixed
additions for `G` on top; it measured slower (see `mulDoubleBasePublic`).

### SM2: signed 6-bit windows for the generator

`mulBase` walks a precomputed table of the generator: window `w` holds the
affine multiples `d · 2^(b·w) · G` for the digit `d`, so a multiplication is
one mixed addition per window and *no* doublings. That table was 64 windows of
16 entries (4-bit digits, 64 KB). The digits are now **signed** — `d` in
`[-32, 31]`, with a carry into the next window — which costs nothing: a
negative digit is the same table entry with `y` flipped, through the same
conditional move the lookup already uses. A 6-bit window therefore needs 33
entries instead of 64, and 256 bits take 43 windows instead of 64.

| | 4-bit unsigned (before) | 6-bit signed (after) |
|---|---:|---:|
| windows (= mixed additions per multiplication) | 64 | **43** |
| table entries (64 bytes each) | 1024 | 1419 |
| table size | 64 KB | 90 KB |
| digits to scan per window | 16 | 33 |
| `mulBase`, best of 3 × 3000 (this machine) | 20.1 µs | **14.3 µs** |
| one-time table build | 1.7 ms | 0.9 ms |

The recoding must not branch — it is a function of the secret scalar — so the
magnitude is `v + negative · (64 - 2v)` in wrapping arithmetic and the sign is
a `cMov` on `y`. `mulBase` is cross-checked against the variable-base wNAF of
the same point for random scalars, on top of the standard vectors (`k = 1, 2,
n-1`, `n·G` → `IdentityElement`, `(n+1)·G = G`).

End-to-end, five alternating A/B pairs of `bench` runs of the two builds on
this machine (medians; the machine drifts ±10% between runs, which is why the
component row above is the primary number):

| benchmark | before | after | |
|---|---:|---:|---:|
| `SM2 key gen` | 32.9 µs | 26.0 µs | −6.9 µs |
| `SM2 sign small` | 45.6 µs | 38.8 µs | −6.7 µs |
| `SM2 verify sml` | 139.1 µs | 135.9 µs | −3.3 µs |

The verify row is the noisy one: it wraps the 14.3 µs `sG` in 96.7 µs of `tP`
chain and the row's standard deviation is ±20 µs, so its true saving is the
same ~6 µs read out of the noise.

The build is batched: the 43 window bases are normalised with one inversion,
then the entries of 8 windows at a time — six inversions instead of the 43 (one
per window) the old build paid, and a ~40 KB stack peak instead of 128 KB.

A wider window is not automatically better: the lookup scans the whole window
(constant time in the digit), so the scan cost grows with the digit count
while the additions shrink with the window count. Measured on the same
machine, best of 3 × 3000, signed windows of 5/6/7 bits give 15.8 / 14.3 /
13.1 µs at 56 / 90 / 150 KB, and an unsigned 8-bit table (256 entries per
window, 512 KB) gives 15.2 µs — slower than the 6-bit signed one at 5.7x the
memory. 6 bits is the knee of that curve.

### SM2: hand-written Montgomery arithmetic for both fields

`sm2_64.zig` (the base field `Fp`) and `sm2_scalar_64.zig` (the scalar field
`Fn`) are fiat-generated: correct and constant time, but generic. Treating the
modulus as four arbitrary limbs costs carry bookkeeping that the field does not
need — a Montgomery multiplication came out at 278 instructions, of which 28
were `mulx`, 20 were stack spills and 24 were `setb`/`movzbl` pairs
materialising each carry into a register (the `adc` chains of fiat's `u128`
sums).

`src/sm2/montgomery.zig` provides `mul`, `square`, `add`, `sub` and `opp` for
both SM2 moduli and re-exports everything else from fiat unchanged:

| | fiat | hand-written |
|---|---:|---:|
| `mul` instructions (`mulx`) | 278 (28) | **204** (28) |
| `square` instructions (`mulx`) | 274 (22) | **182** (22) |
| `add` instructions | 68 | **36** |
| `sub` instructions | 47 | **41** |
| `opp` instructions | 34 | **32** |

This took two passes, and the second one taught more than the first: the
multiplication was rewritten twice (CIOS, then separate product + reduction)
and barely moved, while the *additive* operations, which looked like the
boring part, turned out to be a third of a point doubling.

**First pass: `mul`/`square`/`add` for the modulus.** CIOS written so the
accumulator stays in registers (`u128` sums that LLVM turns into `mulx` +
`adc`), a squaring that exploits `a^2 = lo^2 + 2·lo·hi·2^128 + hi^2·2^256` for
the 128-bit halves (3 + 3 + 4 = 10 multiplies of product instead of 16), and an
`add` that folds the conditional subtraction into one add of `cval = 2^256 - p`:

* `s >= p` is exactly "`s + cval` carries out of four limbs", and the reduced
  value is `s + cval mod 2^256`;
* if `a + b` overflowed `2^256`, the answer is `s + cval` too, without a carry
  out.

so the comparison and the correction are the same add. It moved `dbl` from 300
to 252 ns and `tP` from 96.7 to 80.7 µs (`SM2 verify sml` 140.3 → 108.0 µs,
medians of four alternating A/B pairs of `bench` runs).

**Second pass: the additive operations are the expensive ones.** Two things
were wrong with the first pass. `mul` was still CIOS — four rows of product
interleaved with four reduction rounds, which serialises a chain of 4×(4
multiplies + carry chain); computing the full 512-bit product first (`product`,
four schoolbook rows) and reducing afterwards (`redc`) shortens the dependent
chain by a third, and `mul` now shares `redc` with `square`. And `redc` itself
keeps the carry out of each round in one `pc` register instead of propagating
it into all the higher limbs, and cancels the low limb for free when
`-modulus^-1 == 1` (the base field): `m * modulus[0] + t[i]` is exactly
`t[i] * 2^64`, so the carry is `t[i]` and the first of each round's four
multiplies disappears.

But the real find was `add`. Written limb-wise it was 54 instructions: each
carry has to be materialised into a register (`setb`/`movzbl`), and with the
decision only known at the end, the choice between the two candidates costs
three instructions per limb. Written on `u256`s, the same arithmetic is two
`add`/`adc` chains with one flag each and the choice is four `cmov`s — 36
instructions. `sub` (fiat's, 47) and `opp` (fiat's, 34) take the same
treatment: `sub` adds the modulus back on the borrow, `opp` is `p - a` with `0`
kept as `0`.

Timings, dependent-chain latency, same probe before and after (ns):

| operation | before | after | |
|---|---:|---:|---:|
| `Fp` `mul` / `square` | 30.7 / 20.7 | **20.9 / 18.9** | 0.68x / 0.91x |
| `Fp` `add` / `sub` | 4.9 / 4.2 | **3.4 / 2.7** | 0.69x / 0.64x |
| `Fp` `opp` | 3.9 | **1.6** | 0.41x |
| `Fn` `mul` / `square` | 35.6 / 35.4 | **33.4 / 32.4** | 0.94x / 0.92x |
| `Fn` `add` / `sub` | 4.8 / 4.5 | **3.6 / 2.8** | 0.75x / 0.62x |
| `Fp` / `Fn` inversion | 6.1 / 10.4 µs | **5.6 / 9.5 µs** | 0.91x / 0.92x |

(`Fn` gains less for one reason: `-n^-1 mod 2^64` is not `1`, so the reduction
there keeps the multiply that cancels the low limb — four `mulx` per
multiplication that `Fp` does not pay.)

A point doubling makes eighteen of these additive calls and eight
multiplications, so the balance shifted: the additive calls were about a third
of a doubling and are now about a quarter.

Medians, this machine, seven alternating pairs of the two builds:

| | before | after | |
|---|---:|---:|---:|
| `dbl` (3M + 5S + 18 add/sub) | 221.6 ns | **188.7 ns** | 0.85x |
| `addMixed` (8M + 3S) | 263.3 ns | **253.3 ns** | 0.96x |
| `tP` (256 `dbl` + 43 `addMixed`) | 77.0 µs | **66.3 µs** | 0.86x |
| `mulBase` (43 `addMixed`, affine table) | 12.0 µs | **11.2 µs** | 0.93x |
| `mulDoubleBasePublic` (s·G + t·P) | 152.6 µs | **131.3 µs** | 0.86x |

and end-to-end, five alternating A/B pairs of `bench` runs:

| benchmark | before | after | |
|---|---:|---:|---:|
| `SM2 verify sml` | 102.3 µs | **88.5 µs** | 0.87x |
| `SM2 verify med` | 106.2 µs | **90.5 µs** | 0.85x |
| `SM2 dec small` | 101.8 µs | **88.8 µs** | 0.87x |
| `SM2 enc small` | 121.6 µs | **106.0 µs** | 0.87x |
| `SM2 sign small` | 31.7 µs | **29.1 µs** | 0.92x |
| `SM2 sign cache` | 22.5 µs | **20.0 µs** | 0.89x |
| `SM2 key gen` | 21.2 µs | **19.8 µs** | 0.93x |
| `SM2 digest sml` | 1.06 µs | 1.06 µs | — |

`sign` gains least because a third of it is the `(1+d)^-1` inversion — 255
squarings, a dependent chain that only improved 0.91x. `addMixed` gains least
of the point operations for the opposite reason: its 8M + 3S are independent
multiplications, so what counts there is instruction count rather than chain
length — and the instruction count of `mul` moved least (225 → 204, and 28 of
those are still `mulx`).

Both moduli are checked against the fiat code they replace
(`src/test/sm2_field_test.zig`): 14 boundary values squared against each other
(`0`, `1`, `2^255`, `m-1`, `m-2`, `m-3`, `m/2`, limbs that are all ones…), 2000
random operand pairs per field, and 500 pairs just below the modulus, where
`a + b` always carries out of four limbs — the case the `cval` fold exists for.
Every result must also be canonical (`< modulus`), which both implementations
promise.

Measured and rejected, so that the next round does not repeat them:

* **Karatsuba for the 4×4 product** (9 multiplies instead of 16): latency
  0.75x, throughput no better (1.0x) — fewer multiplies, more additions, and
  the field is limited by instruction throughput.
* **The whole multiplication on wide integers** (`u512`/`u513`): latency 0.96x,
  throughput 1.57x. LLVM breaks the carry chains into shorter ones, which is
  the wrong trade.
* **Shifts and subtractions instead of the multiplies by `p`'s limbs**
  (`p1 = -2^32`, `p2 = -1`, `p3 = -(2^32+1)`): no measurable difference — a
  `mulx` is one uop, a shift-and-sub is two.
* **`sub` in the masked-select shape of `add`**: worse than fiat's subtraction
  (`add`'s identity does not help the borrow path).
* **`redc` with 128-bit rounds** (two rounds of `m * modulus` instead of four):
  fewer dependent rounds, ten more multiplies per reduction — not tried beyond
  a cost model, because the throughput side is what is tight.
* **Two-limb "delayed carry" CIOS or word-by-word propagation**: all within 3%
  of each other; the code in the file is the shortest of the variants that
  measured the same.

Still on the table: `mul` is 204 instructions of which 28 are `mulx` and 52 are
`movq` — the shuffling and spills of a 204-instruction straight-line block are
the largest remaining overhead, and LLVM is not going to remove them without
help. `Fn`'s reduction keeps the four multiplies that `Fp`'s does not, because
`-n^-1 mod 2^64` is not 1. Both are places where only hand-written assembly
would move noticeably.

### SM4-GCM: 8-bit Shoup table

(superseded — see [SM4: four blocks in one pass, vectorised counter mode,
4-byte GHASH](#sm4-four-blocks-in-one-pass-vectorised-counter-mode-4-byte-ghash)
for the 4-byte version, and the changelog for the two SP 800-38D bugs this
table had)

The GHASH multiply went from a 4-bit table (four `mulX` shifts and a lookup per
nibble) to an 8-bit table plus a compile-time reduction table for the eight
bits a byte shift pushes out of the register (`red8`, i.e. multiplication by
`0x87` without carries). One reduction lookup and one table lookup per byte.

| Operation | before | after | speed-up |
|---|---:|---:|---:|
| SM4 GCM seal 64 KB | 1.282 ms | 0.814 ms | **1.58x** |
| SM4 GCM seal 1 KB | 20.3 µs | 13.2 µs | **1.54x** |

### ZUC: local-state keystream

`generateKeystream` keeps the LFSR, `R1` and `R2` in locals for the whole batch
and steps the LFSR as a ring buffer: the produced word overwrites the slot of
the word that is dropped, so no word is ever shifted. Groups of 16 words return
the ring to its starting alignment, which makes every tap index a compile-time
constant. `crypt` XORs whole words.

| Operation | before | after | speed-up |
|---|---:|---:|---:|
| ZUC keystream (per call) | 1.38 µs | 1.12 µs | **1.23x** |
| ZUC crypt 1 KB | 4.05 µs | 3.42 µs | **1.18x** |
| ZUC crypt 64 KB | 192.1 µs | 173.6 µs | **1.11x** |

#### ZUC: vectorised XOR in `crypt`

The XOR step is `@Vector(8, u32)` on AVX2 (4 words elsewhere): the keystream
words are byte-swapped once per vector (`@byteSwap` on a vector is one
`vpshufb`) and XORed with the input read as a vector of native-endian words.
The input and output slices may overlap, so both are accessed through
`align(1)` pointers — reading a `[32]u8` value instead makes LLVM scalarise
the byte-swap into byte-wise loads and `vpinsrd` assembly (measured: ~40 extra
instructions per 32 bytes).

| Operation | before | after | |
|---|---:|---:|---:|
| XOR of 1 KB, the step on its own | 91.1 ns | **12.8 ns** | 7.1x |
| XOR of 64 KB, the step on its own | 6.5–7.1 µs | **1.6 µs** | 4.3x |
| `crypt` 1 KB | 2.687 µs | **2.623 µs** | 0.98x |
| `crypt` 64 KB | 146.2 µs | **143.5 µs** | 0.98x |

which is the whole story of this row: the XOR step got 4-7x faster and
`crypt` moved 2%, because 85% of `crypt` is the keystream generator (a serial
LFSR and a serial `F`, 10.1 ns per 32-bit word, measured on 4096 words) and
12% is `ZUC.init`. The 10-15% that made this a P1 item assumed the XOR was a
third of the time; it is 3%.

Two follow-ups measured and rejected:

* **Pre-shifted S-box tables** (`T0[x] = S0[x] << 24`, `T1[x] = S1[x] << 16`,
  …): the four byte loads and three ORs that build a word become four loads
  and three ORs of already-shifted values, saving ~7 instructions per S-box
  application (~14 per keystream word). Measured: 36.4 µs vs 36.8 µs per 4096
  words — no change. The generator is latency-bound on the serial chain
  (`R1` → `L1` → S-box load → `R1`), and neither form shortens it.
* **A 32-word group instead of 16**: the 16-word unroll is what makes every
  ring-buffer tap index a compile-time constant, and the loop overhead around
  the group is one add and one compare per 16 words. Nothing to win.

### SM3: multi-buffer hashing (`sm3.hashMany`)

Twelve rounds of a hash are a serial chain, so SIMD has to go *across*
messages: `hashMany` runs the compression function of `simd_lanes` messages at
once with `@Vector(simd_lanes, u32)`. The lane count comes from the target's
CPU features at compile time — 16 lanes when AVX-512F is available (512-bit
vectors), 8 on AVX2 (256-bit), 4 otherwise (SSE2, NEON, WASM `v128`) — and the
code is the same portable `@Vector` code either way.

| Operation | before | after | speed-up |
|---|---:|---:|---:|
| 8 × SM3 1 KB, one at a time | 28.4 µs | — | — |
| 8 × SM3 1 KB, `hashMany` | — | 6.4 µs | **4.4x** |

The lane count is now 16 on AVX-512F (512-bit integer vectors), 8 on AVX2 and
4 elsewhere, still the same portable `@Vector` code — nothing in `compressVec`
knows which it is. LLVM turns the rotates into `vprold` and the three-input
XORs into `vpternlog` on the 512-bit path.

| | 8 lanes (AVX2) | 16 lanes (AVX-512F) | |
|---|---:|---:|---:|
| one batch (`hashMany`) | 5.27–5.50 µs | 5.94–6.33 µs | |
| messages per batch | 8 | 16 | |
| **per message** | 0.66–0.69 µs | **0.37–0.40 µs** | **1.76x** |
| speed-up against one-at-a-time (3.4 µs) | 4.9x | **8.4x** | |

(two builds that differ only in the lane constant, five alternating pairs;
the ranges are the min-to-max over the five runs)

The doubling is a 1.76x and not a 2x: the AVX-512 downclock and the wider
register file's spills eat the rest. `SM3 many 1K` in `bench` now hashes a
fixed 16 messages of 1 KB instead of one `simd_lanes` batch, so the row means
the same thing on every target: 6.70 µs with 8 lanes → 8.03 µs with 16 lanes
(0.84 → 0.50 µs per message).

### SM4: four blocks in one pass, vectorised counter mode, 4-byte GHASH

SM4 is latency-bound, not throughput-bound. One round is `t = x1 ^ x2 ^ x3 ^
rk`, four T-table loads of `t`'s bytes, and the XOR of their sum into `x0`:
the loads of round `r` depend on the result of round `r - 1`, so a single
block is a chain of 32 steps of load latency (98 ns per block, ~11 cycles per
round, 5 of which are the load). The load ports are idle half the time.

`SM4.cryptBlocks` runs four blocks through the same round keys and rounds
interleaved — four independent chains, one shared 4 KB T-table — so the loads
of block `l` issue while block `l + 1` waits for its own. ECB, CTR, XTS and
GCM's counter mode all go through it.

| | 1 lane | 2 lanes | 4 lanes | 8 lanes |
|---|---:|---:|---:|---:|
| SM4 ECB, 64 KB | 430 µs | 260 µs | **207 µs** | 212 µs |
| SM4 CTR, 64 KB | 450 µs | 280 µs | **231 µs** | 242 µs |

Four is where the load ports saturate; eight adds spills (16 state words plus
the pointers, against 15 usable registers) and buys nothing. The batch size is
the `block_lanes` constant.

Counter mode adds two things on top: the four counter blocks are built by
adding 1..4 to the tail word (a full byte-wise increment only when it carries
out), and the keystream is XORed in one `@Vector(block_lanes * 2, u64)` — the
byte-wise XOR loop and the byte-wise counter increment of the old
`SM4_CTR.encrypt` cost 16-27 ns per block (65-110 µs over the 4096 blocks of
64 KB, 12-20% of the mode).

GHASH is a serial chain of its own: `z = z·x^8 ^ byte·H` per byte, with the
reduction of the eight bits that fall off the top coming from a 256-entry
`red8` table. Two changes:

* the shift is now folded in with three shifts of the discarded bits
  (`top·0x87` without carries = `(top << 7) ^ (top << 2) ^ (top << 1) ^ top`),
  which is 3 cycles of ALU instead of a 5-cycle load — and it deletes the
  4 KB `red8` table;
* four bytes are multiplied per step, with four 256-entry tables
  (`table[j][b] = b·H·x^(8·(3-j))`). One shift and four independent lookups
  per step, and 4 steps per block instead of 16. All sixteen loads of a block
  depend only on `y`, so they issue together; only the four shifts are a chain.

| | group 1 | group 2 | group 4 |
|---|---:|---:|---:|
| SM4-GCM seal, 64 KB | 357 µs | 314 µs | **282 µs** |
| `SM4_GCM.init` (tables) | 0.39 µs | 0.74 µs | 1.45 µs |
| SM4-GCM seal, 1 KB (init included) | 9.2 µs | 8.4 µs | **7.9 µs** |

Group 4 wins even at 1 KB, where its 1.45 µs table build is inside the
measurement: 0.7 µs per extra table is paid back by four more bytes per step.
The price is a 16 KB context (was 4 KB), which the struct's docs state.

Isolated probe numbers (the range over the trial runs of a probe that times
only the call, no allocation or PRNG in the loop):

| Operation | before | after | speed-up |
|---|---:|---:|---:|
| SM4 ECB, 64 KB | 427–464 µs | 195–215 µs | **2.1x** |
| SM4 CTR, 64 KB | 526–538 µs | 229–244 µs | **2.2x** |
| SM4-GCM seal, 64 KB | 751–800 µs | 279–294 µs | **2.7x** |
| SM4-GCM seal, 1 KB | 12.2 µs | 4.5 µs | **2.7x** |
| SM4 single block | 98–104 ns | 98–104 ns | — |

Bench rows (`bench --json`, one run each side; the rows that this work does not
touch — ZUC, CCM, CMAC, CBC — moved ±8% between the two runs, so treat the
ratios below as ±8%):

| Row | before | after | ratio |
|---|---:|---:|---:|
| SM4 ECB E 1 KB | 7.10 µs | 3.84 µs | 1.85x |
| SM4 ECB E 64 KB | 466 µs | 227 µs | 2.05x |
| SM4 ECB E 1 MB | 7.03 ms | 3.69 ms | 1.90x |
| SM4 CTR E 1 KB | 8.24 µs | 4.28 µs | 1.93x |
| SM4 CTR E 64 KB | 531 µs | 257 µs | 2.07x |
| SM4-GCM 1 KB | 12.78 µs | 6.86 µs | 1.86x |
| SM4-GCM 64 KB | 747 µs | 310 µs | 2.40x |
| SM4 XTS E 1 KB | 8.11 µs | 4.78 µs | 1.70x |
| SM4 XTS E 64 KB | 506 µs | 283 µs | 1.79x |

CBC and CMAC are serial (each block feeds the next), and CCM runs a CBC-MAC
over the ciphertext with its own counter loop, so none of them move.

The two `SM4 ECB E/D 1 MB` rows had to be repaired to measure this at all: they
walked the blocks by hand with `SM4.encryptBlock`, 65536 calls, and spent ~4 ms
of their 7 ms in the 1 MB allocation and PRNG fill. They now go through
`SM4_ECB.encrypt` like the 16 B / 1 KB / 64 KB rows.

#### What did not help (P2-2): `@branchHint` and `@prefetch`

Both were tried where the plan suggested and both measured zero, so only the
cold hints on the four authentication-failure branches are kept (as
documentation of intent, not for the cycles):

| | with hints | without | ratio |
|---|---:|---:|---:|
| SM4 ECB, 64 KB | 198.5 µs | 195.5 µs | 1.015 |
| SM4 CTR, 64 KB | 231.1 µs | 228.4 µs | 1.012 |
| SM4-GCM, 64 KB | 275.4 µs | 278.7 µs | 0.988 |
| SM4-GCM, 1 KB | 4.45 µs | 4.48 µs | 0.993 |

(medians of seven runs of each build; the hints were on the tag-failure
branches of GCM/CCM/KW/ZUC-AEAD and on the sub-batch tails of the ECB and CTR
loops.) The hot loops have no data-dependent branch left to hint at: a block
cipher, GHASH and CTR are straight lines. The tails are one comparison per
call, not per block.

`@prefetch` was tried on the streaming input pointer in `ctrXor`
(`input.ptr + i + 8 * batch`): CTR 64 KB 229.2 vs 228.5 µs, no change. The
hardware prefetcher already follows the sequential stream, and the tables
that are random-access are small enough to stay in L1 (16 KB of GHASH tables +
4 KB of T-tables in a 32 KB L1). Nothing in the non-SM2 hot paths has a
table bigger than that, so there is nothing left to prefetch.

### Not done, and why

- **Target-specific SIMD** (CLMUL GHASH, AVX2/NEON SM4 block batches, AVX2
  SM3): these need inline assembly or target intrinsics that Zig does not
  expose portably, and the project targets portable Zig. The 8-bit table and
  `@Vector` multi-buffer path are the portable answers; on x86-64 with AVX2
  they land within 1.05x (SM4 ECB) and 0.78x (SM3) of GmSSL's assembly.
- **A batch-inverted affine wNAF table for `tP`** (the variable-base
  multiplication of verification and decryption): measured and rejected. The
  5-bit wNAF table has 8 points; normalising it with Montgomery's trick costs
  one inversion (9.8 µs) plus 48 field multiplications (1.8 µs), while the 43
  additions it would turn into mixed additions save 43 × 136 ns = 5.8 µs.
  Net +6 µs: `mulWnaf` 96.7 → 106.5 µs measured, so that table stays Jacobian.
  The saving only wins when the table outlives the multiplication — which is
  the case for the generator's, and why the generator table *is* affine.
- **Allocation removal / object pooling**: the block and hash APIs (`SM4`,
  `SM3`, `ZUC`, `SM2` point arithmetic, `SM9` field arithmetic) do not
  allocate at all — `grep allocator` finds none in their hot paths — so there
  is nothing to pool. The allocating calls are the ones that return
  variably-sized output (SM2/SM9 encryption, the X.509 builders, the KDF
  wrappers).
- **`noalias` / `align` hints**: a slice parameter cannot promise
  non-aliasing without changing the API contract (ZUC's `crypt` and SM4's
  `encryptBlocks` allow `input == output` today), and the hot field arithmetic
  passes values, not pointers, so LLVM already has the information it needs.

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

## Reproducing the reference-implementation comparisons

GmSSL 3.3.0-dev:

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

Tongsuo 8.5.0 and Bouncy Castle 1.67:

```bash
cc -O3 -I ~/work/Crypto/Tongsuo/include scripts/bench_tongsuo_all.c \
  -L ~/work/Crypto/Tongsuo -lcrypto \
  -Wl,-rpath,$HOME/work/Crypto/Tongsuo -o /tmp/bench_tongsuo_all
/tmp/bench_tongsuo_all

javac -cp ~/Desktop/bcprov-jdk15on-1.67.jar \
  scripts/bench_bouncycastle/BenchGM.java
java -cp scripts/bench_bouncycastle:~/Desktop/bcprov-jdk15on-1.67.jar BenchGM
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
- Rows whose mean is below `--min-ns` (default 100) are printed but never
  gated. zBench wraps every single iteration in two `Timestamp.now` calls,
  which cost 17–30 ns on the machines CI uses, so a row measured at that scale
  is timing the harness: `SM4 ECB E 16B` and `SM4 ECB D 16B` sat at 17 ns (the
  whole key schedule plus a block, dead-store-eliminated by LLVM — a real
  single block is ~110 ns, as the 1K row shows) and "regressed" to 24 ns when
  the runner changed CPU. Those two benchmarks now hand their output to
  `std.mem.doNotOptimizeAway` and measure ~310 ns.
- The `bench --json` document records the CPU it ran on. `perf_check.py`
  warns (and fails with `--cpu-strict`) when the baseline and the current run
  were captured on different CPUs: CI's `ubuntu-latest` is a pool of models
  and a change of runner moves every row by 20–30% in the same direction,
  which is not a regression. For the same reason the table ends with the
  **median ratio over the gated rows**: a uniform 1.12x is the machine, a
  single row at 1.67x is the code.
- The baseline is `bench-baseline.json` in the repository, not an Actions
  cache entry. It used to be a cache refreshed after every push to `main` —
  but the refresh step only ran when the comparison *passed*, so an
  intentional change that moved a row (`c8d1178`, the affine public key:
  `SM2 key gen` 22.2 → 37.0 µs) turned the job red and froze the baseline at
  the commit before it; every later run compared against that pre-change file
  and the job could not go green again on its own. A committed baseline is
  diffable, and accepting a shift is an edit to it in the same commit as the
  change that caused it.
- `--update bench-baseline.json` writes the current run as the new baseline
  (that is how an intentional optimisation is accepted). The written document
  records the CPU and `$GITHUB_SHA`, and the comparison prints them, so a
  stale baseline is recognisable in the log. The CI job uploads
  `bench-current.json` even when the comparison fails, which is the file to
  update from: download the `bench-json` artifact of the failing run, then
  `perf_check.py --current bench-current.json --update bench-baseline.json`.
- Seed a local baseline with `perf_check.py --bench ./zig-out/bin/bench --update
  /tmp/baseline.json` if you want to bisect a regression by hand.

The full suite (50 benchmarks, ~100 s) runs in CI; for a quick check use a
filter, e.g. `./zig-out/bin/bench --json --filter SM4`.
