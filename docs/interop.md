# Interoperability

How `gm-zig` interoperates with other GM/T implementations, and what to watch
when you port test vectors in or out.

## Reference implementations used

| Implementation | Use here |
|---|---|
| [GmSSL](https://github.com/guanzhi/GmSSL) 3.3.0-dev | benchmark baseline (`scripts/bench_gmssl_*.c`), ZUC-256 draft vectors, SM9 signature cross-validation (`scripts/sm9_gmssl_interop.sh`, `src/test/data/sm9_gmssl_*`) |
| OpenSSL 3.6 | SM2 PKCS#8 / SPKI / X.509 / CRL / PKCS#10 fixtures (`src/test/data/sm2_*`), SM4-CFB/OFB/CMAC vectors |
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

## SM2 keys, certificates and requests (PKCS#8, SPKI, X.509, CRL, PKCS#10)

`sm2.keys` and `sm2.x509` read and write the encodings OpenSSL produces, and
OpenSSL reads ours:

| Object | Ours | OpenSSL | GmSSL |
|---|---|---|---|
| PKCS#8 private key | `sm2.keys.encodePrivateKeyDer/Pem` | byte-identical output for the same key (`src/test/sm2_keys_test.zig`) | same ASN.1 |
| SubjectPublicKeyInfo | `sm2.keys.encodePublicKeyDer/Pem` | byte-identical (`src/test/sm2_keys_test.zig`) | same ASN.1 |
| X.509 v3 certificate | `sm2.x509.CertificateBuilder` | parses and verifies (`openssl verify -CAfile ...`) | same ASN.1 |
| PKCS#10 request | `sm2.x509.CsrBuilder` | `openssl req -verify` says OK | same ASN.1 |
| CRL | `sm2.x509.Crl.parse` (read only) | `openssl ca -gencrl` fixtures parse and verify | same ASN.1 |
| `subjectAltName` + hostname | `subjectAltNameValue`, `Certificate.verifyHostName` | same verdicts as `openssl verify -verify_hostname` / `-verify_ip` (`src/test/data/sm2_cert_san.der`) | — |

Algorithm identifiers: `id-ecPublicKey` `1.2.840.10045.2.1` with the SM2 curve
`1.2.156.10197.1.301`, and `SM2-with-SM3` `1.2.156.10197.1.501` for signatures.

**The SM2 identity used for X.509 signatures differs between implementations.**
OpenSSL 3.6 signs certificates, CRLs and requests with an *empty* identity
(`ENTL = 0`, no ID bytes), while the SM2 default — and what GmSSL uses — is
`"1234567812345678"`. `Certificate.verify`, `Crl.verify` and `Csr.verify` try
the empty identity first and then the default, so either kind verifies. When
*signing*, `CertificateBuilder.user_id` / `CsrBuilder.user_id` default to the
empty identity (so OpenSSL and `openssl verify` accept the result); set
`user_id = x509.default_sm2_id` for GmSSL-style signatures. Use `verifyWithId`
to check with an explicit identity.

SM4 modes with OpenSSL-verified vectors: `SM4_CFB` and `SM4_OFB` match
`openssl enc -sm4-cfb/-sm4-ofb` (including partial final blocks) and
`SM4_CMAC` matches `openssl mac -cipher SM4-CBC CMAC`.

## SM9 cross-validation with GmSSL

`scripts/sm9_gmssl_interop.sh` checks both directions end to end:

1. `gmssl sm9setup`, `gmssl sm9keygen` and `gmssl sm9sign` produce a master
   public key and a signature; `sm9.standard.verify` checks it.
2. `scripts/sm9_gmssl_interop.zig sign` derives a master key pair, signs and
   writes the master public key PEM plus a signature in GmSSL's format;
   `gmssl sm9verify` prints `sm9verify success`.

The fixtures from step 1 are committed (`src/test/data/sm9_gmssl_mpk.bin`,
`sm9_gmssl_sig.der`) and re-checked by
`src/test/sm9_gmssl_interop_test.zig`, so the agreement with GmSSL is part of
`zig build test` even without a GmSSL checkout.

Two encoding notes for SM9:

- GmSSL writes signature points as `04 ‖ x ‖ y` and the Fp2 coordinates in
  `(c1, c0)` order (the same order the standard's `C1` uses); our
  `Signature`/`G1` types use the same convention, only the ASN.1 wrapper
  (`SEQUENCE { OCTET STRING h, BIT STRING S }`) is GmSSL-specific and is
  converted by the interop script.
- The SM9 master public key PEM label is `SM9 SIGN MASTER PUBLIC KEY` (GmSSL),
  which is unrelated to X.509; `sm9` has no certificate standard, so the
  project does not define an "SM9 certificate" format. Identities are raw byte
  strings passed to `signUserKey`/`encryptUserKey`.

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

- **Performance**: SM4-GCM now uses a 4-bit Shoup GHASH table (~4x faster than
  v0.2.0); ZUC keystream and SM9 key extraction are still slower than GmSSL's
  optimised C — the measured gaps are listed in
  [performance.md](performance.md).
- **SM2 X.509 signatures**: OpenSSL uses an empty SM2 identity, GmSSL uses
  `1234567812345678`; see the section above for how both verify.
- **No SM2 "infinity encoding"**: GmSSL accepts the `0x00`-encoded identity
  point in some code paths; `gm-zig` always rejects the identity element.
- **SM9**: the legacy simplified SM9 API that existed before the BN254 rewrite
  was removed; only the standard API (`sm9.standard`) remains.

## Interop tests in this repository

- `src/test/sm9_standard_test.zig` — external SM9 vectors plus boundary cases.
- `src/test/zuc256_test.zig`, `src/test/zuc_modes_test.zig` — ZUC-256 draft
  vectors, GM/T 0001.2/0001.3 vectors.
- `src/test/sm2_signature_test.zig` — the GM/T 0003.2 sample data.
- `src/test/sm2_x509_test.zig` — OpenSSL certificates, CRLs and requests; the
  hostname test asserts the same answers `openssl verify -verify_hostname` /
  `-verify_ip` give for the SAN fixture.
- `scripts/bench_gmssl_all.c`, `scripts/bench_gmssl_sm9.c` — C harnesses that
  build the same operations with GmSSL for side-by-side timing.
