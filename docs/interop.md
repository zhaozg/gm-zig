# Interoperability

How `gm-zig` interoperates with other GM/T implementations, and what to watch
when you port test vectors in or out.

## Reference implementations used

| Implementation | Use here |
|---|---|
| [GmSSL](https://github.com/guanzhi/GmSSL) 3.x | benchmark baseline (`scripts/bench_gmssl_*.c`), ZUC-256 draft vectors |
| [gmalg](https://github.com/emmansun/gmsm) (Go) | SM9 standard signature/encryption vectors |
| GB/T 32905 / GM/T 0004 appendices | SM3 sample messages ("abc", the 64-byte `abcd` pattern) |
| GM/T 0002 appendix | SM4 known-answer test |
| GM/T 0001.1–.3 appendices | ZUC-128 keystream, 128-EEA3 and 128-EIA3 vectors |

Vectors are embedded as `test "..."` blocks in `src/test/` (or next to the
implementation for SM3/SM4/ZUC/SM9 primitives) so `zig build test` re-checks
them on every push.

## Byte-level conventions

- **SM2 signature encoding** is `r ‖ s` (32 + 32 bytes) in `signature.Signature.toBytes()`,
  big-endian, matching the GM/T 0003.2 output order. DER encoding is available
  separately (`sm2.utils.encodeSignatureDER` / `decodeSignatureDER`), case
  sensitive to the `r`/`s` INTEGER encoding but tolerant of leading zeros where
  the standard allows them.
- **SM2 ciphertext** defaults to `C1C2C3` (the GM/T 0003.4 order); pass
  `.c1c3c2` to `encrypt`/`decrypt` or `encryptWithFormat` for implementations
  (Bouncy Castle, older GmSSL builds) that use the other order. `C1` is the
  uncompressed SEC1 point (65 bytes, prefix `0x04`).
- **SEC1 points**: uncompressed (`0x04`, 65 bytes) and compressed (`0x02`/`0x03`,
  33 bytes) are both accepted; the identity element is rejected.
- **SM9 `Ciphertext`** serializes as `C1 ‖ C3 ‖ C2` where `C1` is the 64-byte
  `(x, y)` of `G1` (no SEC1 prefix), matching GM/T 0044-2016 and gmalg.
- **SM9 signature** is `h` (32 bytes, big-endian) followed by `S` (64 bytes:
  `x ‖ y` over `G1`), matching GM/T 0044-2016.
- **ZUC** keystream words are big-endian 32-bit integers; `crypt` writes bytes in
  stream order (word 0's most significant byte first).
- **SM4-GCM**: 12-byte nonce (IV), 16-byte tag, no nonce-length encoding. If you
  interop with an implementation that allows other IV lengths, convert first.

## Interop checklist when comparing with another implementation

1. **Same user ID for SM2 signature.** The default `"1234567812345678"` is used
   when `SignatureOptions.user_id` is `null`. A different ID gives a different
   `ZA` and therefore a different signature.
2. **Same ciphertext order for SM2.** `C1C2C3` vs `C1C3C2` is the most common
   cause of a "decryption failed" report.
3. **Same SM9 identifier bytes.** SM9 hashes the raw `ID` bytes; do not prefix
   or encode them.
4. **ZUC MAC length.** `ZUC256MAC` supports 32/64/128-bit tags — make sure both
   sides agree (`macbits_in`).
5. **Check the endianness of scalars** in the low-level APIs: `SM2.mul(s, .big)`
   vs `.little` changes the scalar, while the high-level signature / encryption
   APIs always use big-endian per the standard.

## Known differences from GmSSL

- **Performance**: SM4-GCM (bitwise GHASH), ZUC keystream and SM9 key
  extraction are slower than GmSSL's optimised C; the measured gaps and the
  planned fixes are listed in [performance.md](performance.md).
- **No SM2 "infinity encoding"**: GmSSL accepts the `0x00`-encoded identity
  point in some code paths; `gm-zig` always rejects the identity element.
- **SM9**: the legacy simplified SM9 API that existed before the BN254 rewrite
  was removed; only the standard API (`sm9.standard`) remains.

## Interop tests in this repository

- `src/test/sm9_standard_test.zig` — external SM9 vectors plus boundary cases.
- `src/test/zuc256_test.zig`, `src/test/zuc_modes_test.zig` — ZUC-256 draft
  vectors, GM/T 0001.2/0001.3 vectors.
- `src/test/sm2_signature_test.zig` — the GM/T 0003.2 sample data.
- `scripts/bench_gmssl_all.c`, `scripts/bench_gmssl_sm9.c` — C harnesses that
  build the same operations with GmSSL for side-by-side timing.
