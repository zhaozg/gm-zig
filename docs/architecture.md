# Architecture

`gm-zig` is a single Zig package (`gmlib`) plus a small demo CLI (`gm`) and a
benchmark binary (`bench`). There are no C dependencies and no build-time code
generation: everything is portable Zig, so the same sources build for Linux,
macOS, Windows and WebAssembly.

## Module map

```
src/
├── root.zig            # the `gmlib` module: re-exports everything + GmError
├── version.zig         # semantic version (single source of truth in code)
├── secure.zig          # zeroing, constant-time compare, all-zero scan
├── random.zig          # the only place that touches the OS CSPRNG
├── common.zig          # fiat-style Montgomery field scaffold (SM2, SM9)
├── sm3.zig             # SM3 hash + HMAC
├── sm4.zig             # SM4 block cipher + ECB/CBC/CTR/GCM/XTS
├── zuc.zig             # ZUC-128, EEA3, EIA3, ZUC-256, ZUC_AEAD
├── der.zig             # ASN.1 DER reader/writer (TLV, OID, time helpers)
├── pem.zig             # PEM (RFC 7468) encode/decode
├── sm2.zig             # namespace: SM2, kp, signature, key_exchange, encryption, utils, keys, x509
│   ├── group.zig       # curve group: Jacobian arithmetic, scalar mul, SEC1
│   ├── field.zig       # base field Fp
│   ├── fp.zig          # Fp: fiat sm2_64.zig + the hand-written five
│   ├── fn.zig          # Fn: fiat sm2_scalar_64.zig + the same five
│   ├── montgomery.zig  # hand-written mul/square/add/sub/opp (both moduli)
│   ├── scalar.zig      # scalars mod n, nonce generation
│   ├── keypair.zig     # KeyPair generate/import/zeroize
│   ├── signature.zig   # GM/T 0003.2 signature
│   ├── encryption.zig  # GM/T 0003.4 public-key encryption
│   ├── key_exchange.zig# GM/T 0003.3 key exchange
│   ├── utils.zig       # KDF, ZA user hash, DER signature encoding
│   ├── keys.zig        # PKCS#8 private keys, SPKI public keys (DER + PEM)
│   └── x509.zig        # certificates, CRLs, PKCS#10 requests
├── sm9.zig             # namespace: bn, pairing, standard, hash
│   ├── bn.zig          # BN254 Fp/Fp2/Fp4/Fp12, G1/G2, comb tables
│   ├── pairing_bn.zig  # R-ate pairing (Miller loop + final exponentiation)
│   ├── standard.zig    # GM/T 0044-2016: key extraction, sign, encrypt, key agreement
│   ├── hash.zig        # H1, H2, H and the SM3-based KDF
│   └── mod.zig         # internal re-export barrel
├── main.zig            # demo CLI (`gm`)
├── wasm.zig            # freestanding WASM exports (no OS, no threads)
├── wasmRng.zig         # JS-seeded generator used by the WASM build
├── bench.zig, bench/   # zBench benchmark suite (`bench`)
├── leak_check.zig      # allocator-heavy paths for `zig build valgrind`
└── test/               # integration, property, fuzz, perf-guard and doc tests
```

### Layering

```
        root.zig (GmError, version, re-exports)
            │
   ┌────────┼────────┬───────────┬──────────┐
 sm3.zig  sm4.zig   zuc.zig    sm2.zig    sm9.zig
   │        │         │            │          │
   └────────┴────┬────┴────────────┘          │
            common.zig, secure.zig, random.zig
                                            │
                  der.zig, pem.zig ── sm2/keys.zig, sm2/x509.zig
```

- **`secure.zig` and `random.zig` are leaves.** Every module may use them; they
  use nothing from the library. `random.zig` is the only caller of
  `std.Io.random` (enforced by `scripts/security_lint.sh`).
- **`der.zig` and `pem.zig` are codecs with no library dependencies.**
  `sm2/keys.zig` and `sm2/x509.zig` build on them (they add the SM2 OIDs and
  signatures); nothing in `sm3`/`sm4`/`zuc`/`sm9` uses them. `der.zig` and
  `sm2/x509.zig` take their DER identifier octets, time decoding and hostname
  matching from `std.crypto.Certificate` (`der.Identifier`,
  `parseTime`, `Parsed.verifyHostName`) and keep only what std lacks: a
  bounds-checked reader, an encoder and SM2-specific structure parsing.
- **`sm2/` and `sm9/` are self-contained stacks.** `sm2/utils.zig` needs SM3,
  `sm9/hash.zig` needs SM3; nothing in `sm3`, `sm4`, `zuc` depends on the
  public-key modules.
- **`root.zig` only aggregates.** It defines `GmError` and re-exports the
  modules; the comptime checks at its bottom assert that every per-module error
  set is a subset of `GmError`.

## Error model

The public API never panics on bad input (only on violated `assert`
preconditions, which are documented). Failures are error unions whose error
sets are *subsets of `GmError`* — so a caller can handle everything with a
single `switch`, or let the specific set flow through:

| Module | Error set |
|---|---|
| `sm9.standard` | `sm9.standard.Error` |
| `sm9.hash` | `sm9.hash.HashError` |
| `sm9.pairing` | `sm9.pairing.PairingError` |
| `sm2.signature` | `SignError`, `VerifyError` |
| `sm2.encryption` | `encryption.Error` |
| `sm2.key_exchange` | `key_exchange.Error` |
| `sm2.kp` | `kp.Error` (`IdentityElementError` on `generate`) |
| `sm2.utils` | `KdfError`, `InvalidSignature` |
| `sm3`, `sm4`, `zuc`, `secure`, `random` | infallible (documented "Errors: none") |

Verification-style APIs that answer a yes/no question return `bool` for a
mismatch (constant-time) and use errors only for malformed input:
`sm2.signature.verify`, `sm4.SM4_GCM.decrypt`, `zuc.ZUC.verifyMAC`.

## Memory and secret handling

- **Caller-owned, explicit lifetimes.** Where the library allocates, it says so
  in the doc comment and the caller releases it (`Ciphertext.deinit`,
  `KeyExchangeResult.deinit`, `allocator.free` for plaintexts). There is no
  hidden global allocator.
- **Secret zeroization lives next to the secret.** Key material is wiped by
  `zeroize()` / `deinit()` on the structure that owns it, plus `defer
  secure.zero(...)` for intermediate buffers. See
  [security.md](security.md) for the full audit, including the list of buffers
  that were deliberately *not* wiped because they are public (ciphertexts,
  DER encodings).
- **No `catch unreachable` on secret-dependent paths.** Fallible operations
  (`KeyPair.generate`, `KeyExchangeContext.init`, `SM2.random`) return error
  unions instead of panicking.

## Constant-time properties

The invariants that the library claims are checked three ways:

1. **Source lint** — `scripts/ct_lint.sh` forbids variable-time comparisons in
   authentication modules and requires the constant-time helpers to stay in
   place; it also asserts the SM9 scalar ladders do not branch on the scalar.
2. **Behavioural test** — `test "Constant-time properties"` in
   `src/test/secure_test.zig` checks that `secure.constantTimeEqual` and
   `secure.isAllZero` scan the whole input (a mismatch at byte 0 must not be
   faster than one at byte 31, within a loose bound).
3. **Review** — [security.md](security.md) lists the branches that may still
   depend on data values.

## Data flow examples

**SM2 signature** (`sm2/signature.zig`): `ZA = SM3(ENTL_A ‖ ID_A ‖ a ‖ b ‖ x_G ‖
y_G ‖ x_A ‖ y_A)`; `e = SM3(ZA ‖ M)`; per-attempt nonce `k ← random.bytes`,
`R = k·G`, `r = (e + x_R) mod n`, `s = ((1 + d)·(k − r·d)) mod n`; retry on
zero or out-of-range values. Verification recomputes `t = (r + s) mod n`, `R =
s·G + t·P` and compares `x_R`/`r` in constant time.

**SM2 encryption** (`sm2/encryption.zig`): nonce `k`, `C1 = k·G`, `(x2,y2) =
k·P`, `t = KDF(x2 ‖ y2, len)`, `C2 = M ⊕ t`, `C3 = SM3(x2 ‖ M ‖ y2)`; decryption
recomputes `t` from `d·C1` and checks `C3` in constant time before returning
plaintext.

**SM9 signature** (`sm9/standard.zig`): key extraction and signing use the
BN254 R-ate pairing from `sm9/pairing_bn.zig`; the scalar multiplications on
the secret scalar run through the masked ladders in `sm9/bn.zig`
(`selectG1Jac`/`selectG2Jac`, no branches).

**ZUC AEAD** (`zuc.zig`): a keystream from the ZUC state plus a 32-bit EIA3 tag
over the ciphertext, compared with `secure.constantTimeEqual`.

## Build steps

| Step | What it does |
|---|---|
| `zig build` | build `gm` (or `gm.wasm` for WASM targets) into `zig-out/bin` |
| `zig build test` | run the integration suite (`src/test.zig`) and the library-root tests |
| `zig build test-bin` | install the test executable as `zig-out/bin/gm-tests` (for valgrind/kcov) |
| `zig build fuzz` | build the `-ffuzz`-instrumented test binary (`zig-out/bin/gm-tests-fuzz`) |
| `zig build docs` | Zig autodoc HTML for the `gmlib` module into `zig-out/docs/api` |
| `zig build coverage` | run the tests under kcov into `coverage-out/` (needs `kcov`) |
| `zig build valgrind` | run the allocator-heavy tests under valgrind (Linux) |
| `zig build bench` | run the zBench suite (`./zig-out/bin/bench --list`) |
| `zig build -Dtarget=wasm32-wasi` | WASI build (CLI + library) |
| `zig build -Dtarget=wasm32-freestanding` | freestanding WASM exports only |

The freestanding WASM target skips the benchmark executable: it needs
`std.Io.Threaded`, which does not exist without an OS. `src/wasm.zig` passes
`undefined` as the `std.Io` argument because the WASM RNG (`wasmRng.zig`) is
JS-seeded and never touches `io`.

## Hot paths

- `sm3.hashMany` duplicates the compression function over `@Vector(L, u32)`
  lanes (`L` from `builtin.cpu.features`), so batch hashing is portable SIMD
  with no intrinsics.
- `sm4` runs four blocks per pass through the round function (`cryptBlocks`,
  `block_lanes = 4`) to overlap the T-table load latency; `SM4_GCM` multiplies
  GHASH four bytes at a time through four 256-entry Shoup tables and folds the
  reduction of the bits a byte shift discards in with shifts (no `red8` table).
- `sm9/pairing_bn.zig` runs the Miller loop in Jacobian coordinates on the
  twist and multiplies by sparse line functions; `pairingReference` is the
  original all-`Fp12` implementation, kept as the test oracle.
- `sm2/group.zig` keeps both window tables in Jacobian coordinates (normalising
  them costs a field inversion) and uses the fixed-base comb for the generator.
