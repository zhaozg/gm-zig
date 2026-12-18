# Standards Compliance Matrix

Which GM/T standard each module implements, and what is verified against
published test vectors versus against the implementation's own round-trips.

Legend: ✅ implemented and covered by vectors from the standard (or an external
reference implementation), ☑️ implemented and covered by self-consistency tests,
⬜ not implemented.

## Algorithms

| Standard | Algorithm | Module | Status | Evidence in `src/test/` |
|---|---|---|---|---|
| GM/T 0004-2012 | SM3 hash | `sm3.zig` | ✅ | "algorithm source sample: abc" / 64-byte `abcd` pattern (the GB/T 32905 examples), streaming vs one-shot |
| GM/T 0004-2012 | HMAC-SM3 | `sm3.zig` `hmac` | ✅ | "HMAC-SM3 basic/consistency/long key/empty key" |
| GM/T 0002-2012 | SM4 block cipher | `sm4.zig` | ✅ | "SM4 Known Answer Test" (the standard's plaintext/key/ciphertext triple), ECB/CBC/CTR/GCM/XTS round-trips |
| GM/T 0002-2012 | SM4-GCM (AEAD) | `sm4.zig` `SM4_GCM` | ☑️ | "SM4-GCM mode encryption and decryption", "different nonces", tag rejection |
| IEEE 1619 | SM4-XTS | `sm4.zig` `SM4_XTS` | ☑️ | "SM4-XTS mode encryption and decryption", "different tweaks" |
| GM/T 0001-2012 | ZUC-128 keystream | `zuc.zig` | ✅ | "ZUC-128 standard test vector 1/2/3" |
| GM/T 0001.2-2012 | 128-EEA3 | `zuc.zig` `eea3Encrypt` | ✅ | "128-EEA3 GM/T 0001.2 vectors" |
| GM/T 0001.3-2012 | 128-EIA3 | `zuc.zig` `eia3GenerateMac` | ✅ | "128-EIA3 GM/T 0001.3 vectors" |
| ZUC-256 (draft / GmSSL) | ZUC-256 keystream + MAC | `zuc.zig` `ZUC256`, `ZUC256MAC` | ✅ | "ZUC-256 draft keystream vectors", "ZUC-256 MAC 32/64/128-bit vectors" |
| — | ZUC AEAD helper | `zuc.zig` `ZUC_AEAD` | ☑️ | `ZUC_AEAD` seal/open tests (project-specific construction, see below) |
| GM/T 0003-2012 | SM2 curve and group | `sm2/group.zig`, `sm2/field.zig`, `sm2/scalar.zig` | ✅ | "Verify base point is on curve", doubling/addition/negation properties, SEC1 vectors from the standard |
| GM/T 0003.2-2012 | SM2 signature | `sm2/signature.zig` | ✅ | "SM2 signature with algorithm source sample data" plus round-trips and error cases |
| GM/T 0003.3-2012 | SM2 key exchange | `sm2/key_exchange.zig` | ☑️ | initiator/responder agreement, confirmation, role and identity-element rejection |
| GM/T 0003.4-2012 | SM2 public-key encryption | `sm2/encryption.zig` | ☑️ | C1C2C3 and C1C3C2 round-trips, MAC verification, ciphertext length validation |
| GM/T 0044-2016 | SM9 signature | `sm9/standard.zig` | ✅ | "SM9 standard signature matches external reference vector" (gmalg vectors) |
| GM/T 0044-2016 | SM9 encryption | `sm9/standard.zig` | ✅ | "SM9 standard encryption matches external reference vector" |
| GM/T 0044-2016 | SM9 key agreement | `sm9/standard.zig` | ☑️ | "SM9 standard key agreement derives the same key" |
| GM/T 0044-2016 | SM9 key extraction / KDF | `sm9/standard.zig`, `sm9/hash.zig` | ✅ | covered through the signature/encryption vectors; KDF all-zero rejection |
| — | BN254 pairing (R-ate) | `sm9/pairing_bn.zig`, `sm9/bn.zig` | ✅ | pairing bilinearity, Frobenius, and the external SM9 vectors above |

## Boundary and rejection coverage

| Case | Where |
|---|---|
| SM9 ID length and message length boundaries | `sm9_standard_test.zig` "SM9 standard signature boundary vectors", "SM9 encryption message length boundaries" |
| SM9 nonce / signature component out of range | "SM9 nonce and signature boundary rejection" |
| SM2 non-canonical encodings, invalid SEC1 points | `sm2_group_test.zig` |
| SM2 empty message, `r`/`s` = 0, `r + s = n` | `sm2_signature_test.zig` |
| SM2 ciphertext truncation / wrong MAC | `sm2_encryption_test.zig` |
| ZUC empty and unaligned messages | `zuc.zig` tests, `zuc_modes_test.zig` |
| KDF all-zero stream | `sm2_encryption_test.zig`, `sm9/hash.zig` |

## Deliberate deviations and project-specific choices

- **SM4-GCM and SM4-XTS** are implemented per the usual GCM (NIST SP 800-38D)
  and XTS (IEEE 1619) constructions with SM4 as the block cipher; GM/T 0002
  itself only specifies the block cipher. GHASH is a straightforward bitwise
  GF(2^128) multiply — correct but slow (tracked in `ROADMAP.md` priority P0).
- **ZUC AEAD** (`zuc.ZUC_AEAD`) is a project-specific construction: a ZUC
  keystream plus a 32-bit EIA3 tag over the ciphertext. It is *not* a
  standardised AEAD mode; prefer `sm4.SM4_GCM` for standard AEAD.
- **SM9 nonce randomisation**: like the reference implementations, signing and
  encryption draw a fresh nonce per attempt and retry when the derived value is
  out of range; this keeps the API fallible only for real failures.
- **Unknown-ordering checks**: SM2 uses the "reject the identity element"
  defence from GM/T 0003.5-style guidance rather than the optional
  public-key-infinity encodings.

## Not implemented (see `ROADMAP.md` Phase 3)

- SM3-CMAC, SM3-HKDF, SM3-PBKDF2, SM3-XOF
- SM4-CFB / OFB / CCM / key wrap
- SM2 X.509 certificate handling, PKCS#8 / SPKI / CSR
- SM9 certificate formats and batch verification
