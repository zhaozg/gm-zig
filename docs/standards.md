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
| RFC 2104 | HMAC over SM3 (generic) | `sm3.zig` `hmac` | ✅ | same tests; long keys are hashed first |
| — | CMAC over the SM3 compression function | `sm3.zig` `CMAC`, `cmac` | ☑️ | "CMAC: reference vectors..." against an independent reference implementation; streaming split tests |
| RFC 5869 | HKDF-SM3 | `sm3.zig` `hkdfExtract`, `hkdfExpand`, `hkdf` | ☑️ | "HKDF: RFC 5869 style vectors with SM3" (independent reference) |
| RFC 2898 / 8018 | PBKDF2-HMAC-SM3 | `sm3.zig` `pbkdf2Into`, `pbkdf2` | ☑️ | "PBKDF2-HMAC-SM3: reference vectors", argument checks |
| — | SM3-XOF (counter mode) | `sm3.zig` `Xof` | ☑️ | "XOF: counter-mode output stream" |
| GM/T 0002-2012 | SM4 block cipher | `sm4.zig` | ✅ | "SM4 Known Answer Test" (the standard's plaintext/key/ciphertext triple), ECB/CBC/CTR/GCM/XTS round-trips |
| GM/T 0002-2012 | SM4-GCM (AEAD) | `sm4.zig` `SM4_GCM` | ✅ | "SM4-GCM: SP 800-38D known answers" — expected values from an independent SP 800-38D implementation over OpenSSL SM4-ECB (its GHASH checked against the NIST AES-GCM vectors), empty/20/32/64-byte messages with and without AAD, tamper rejection |
| SP 800-38A | SM4-CFB128 | `sm4.zig` `SM4_CFB` | ✅ | OpenSSL vectors (`openssl enc -sm4-cfb`), partial final block, streaming |
| SP 800-38A | SM4-OFB | `sm4.zig` `SM4_OFB` | ✅ | OpenSSL vectors (`openssl enc -sm4-ofb`), byte-at-a-time streaming |
| RFC 3610 | SM4-CCM | `sm4.zig` `SM4_CCM` | ☑️ | RFC 3610 reference vectors (independent implementation over OpenSSL SM4-ECB), 16- and 8-byte tags, tamper rejection, long AAD |
| RFC 3394 | SM4 key wrap (KW) | `sm4.zig` `SM4_KW` | ☑️ | wrap/unwrap vectors from an independent RFC 3394 implementation, tamper detection |
| SP 800-38B | SM4-CMAC | `sm4.zig` `SM4_CMAC`, `cmac` | ✅ | OpenSSL (`openssl mac -cipher SM4-CBC CMAC`) vectors, one-block/multi-block/empty |
| RFC 5958 / 5280 | PKCS#8 private key, SPKI public key | `sm2/keys.zig` | ✅ | byte-identical to OpenSSL for the same key, round-trips, tamper rejection |
| RFC 5280 | X.509 v3 certificate parse | `sm2/x509.zig` `Certificate` | ✅ | OpenSSL-generated certificate parses and verifies; ours is accepted by `openssl verify` |
| RFC 5280 | X.509 v3 certificate generation | `sm2/x509.zig` `CertificateBuilder` | ✅ | parse-back, extension round-trip, signature verified by us and by OpenSSL |
| RFC 5280 | CRL parse | `sm2/x509.zig` `Crl` | ✅ | OpenSSL CRLs (empty and with a revoked entry) parse, verify, `isRevoked` |
| RFC 2986 | PKCS#10 certificate request | `sm2/x509.zig` `Csr`, `CsrBuilder` | ✅ | OpenSSL CSR parses and verifies; ours passes `openssl req -verify` |
| RFC 6125 | SM2 certificate hostname matching | `sm2/x509.zig` `Certificate.verifyHostName` | ✅ | agrees with `openssl verify -verify_hostname` / `-verify_ip` on the SAN fixture (exact, wildcard, IP, mismatch) |
| ITU-T X.690 | DER, PEM (RFC 7468) | `der.zig`, `pem.zig` | ☑️ | round-trips, malformed-input rejection, fuzz harnesses |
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
| GM/T 0044-2016 | SM9 signature | `sm9/standard.zig` | ✅ | "SM9 standard signature matches external reference vector" (gmalg vectors) and "SM9: verify a signature produced by the GmSSL CLI" |
| GM/T 0044-2016 | SM9 batch verification | `sm9/standard.zig` `verifyBatch` | ☑️ | agrees with one-by-one verification, per-item results, empty batch, invalid entries |
| GM/T 0044-2016 | SM9 encryption | `sm9/standard.zig` | ✅ | "SM9 standard encryption matches external reference vector" |
| GM/T 0044-2016 | SM9 key agreement | `sm9/standard.zig` | ☑️ | "SM9 standard key agreement derives the same key" |
| GM/T 0044-2016 | SM9 key extraction / KDF | `sm9/standard.zig`, `sm9/hash.zig` | ✅ | covered through the signature/encryption vectors; KDF all-zero rejection |
| — | BN254 pairing (R-ate) | `sm9/pairing_bn.zig`, `sm9/bn.zig` | ✅ | pairing bilinearity, Frobenius, and the external SM9 vectors above |

## Standard-library reuse (`std.crypto.Certificate`)

Where the standard library already has the primitive, it is used rather than
re-implemented:

| Piece | Taken from std |
|---|---|
| DER identifier octets (`der.tag.*`) | `std.crypto.Certificate.der.Identifier` / `Tag` / `PC` / `Class`, bit-cast to the octet on the wire |
| `UTCTime` / `GeneralizedTime` decoding (`der.parseTime`) | `std.crypto.Certificate.parseTime` — the tag selects the time type, `UTCTime` must be 13 bytes, fractional seconds in `GeneralizedTime` are tolerated |
| Hostname matching (`Certificate.verifyHostName`) | `std.crypto.Certificate.Parsed.verifyHostName` (RFC 6125 exact/wildcard matching, `iPAddress`, common-name fallback) |

SIMD is expressed with Zig's portable `@Vector` (`sm3.hashMany`); the lane
count is read from `builtin.cpu.features` at compile time (8 with AVX2, 4
otherwise). No target intrinsics or inline assembly are used, so the same
source builds for every target in the test matrix.

What stays in this library, and why:

- **The DER reader and writer.** std has no encoder, and
  `std.crypto.Certificate.der.Element.parse` takes the length octets at face
  value — a truncated certificate would index out of bounds. `der.Reader`
  enforces the DER minimal-length rule and the truncation check, and that is
  also what keeps std's SAN walk in bounds (`validateGeneralNames` runs first).
- **Certificate / CRL / CSR parsing and signing.**
  `std.crypto.Certificate.parse` has no SM2-with-SM3 entry in its algorithm
  table, so it cannot read SM2 certificates at all; the structure walk, the
  signature checks and the encoders are SM2-specific.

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

- **SM4-GCM, -XTS, -CFB, -OFB, -CCM, -KW and -CMAC** are implemented per the
  usual constructions (NIST SP 800-38D, IEEE 1619, SP 800-38A, RFC 3610,
  RFC 3394, SP 800-38B) with SM4 as the block cipher; GM/T 0002 itself only
  specifies the block cipher. GHASH uses a 4-bit Shoup table (§ performance).
- **SM3-CMAC is not a GM/T standard construction.** GM/T 0004-2012 defines the
  hash and HMAC only; `sm3.CMAC` is the SP 800-38B CMAC structure instantiated
  over the SM3 compression function `CF` used as a keyed PRF (`F_K(M) = CF(K, M)`,
  documented in the source. For an interoperable CMAC use `sm4.SM4_CMAC`.
- **SM3-XOF is not standardised either**; `sm3.Xof` is the SM2 KDF construction
  (GM/T 0003.4) turned into a squeeze interface: `SM3(Z ‖ INT_32_BE(counter))`.
- **X.509 and CRL signing** use SM2-with-SM3 (`1.2.156.10197.1.501`). OpenSSL
  3.6 signs with an empty SM2 identity, GmSSL with `1234567812345678`; see
  [interop.md](interop.md).
- **ZUC AEAD** (`zuc.ZUC_AEAD`) is a project-specific construction: a ZUC
  keystream plus a 32-bit EIA3 tag over the ciphertext. It is *not* a
  standardised AEAD mode; prefer `sm4.SM4_GCM` for standard AEAD.
- **SM9 nonce randomisation**: like the reference implementations, signing and
  encryption draw a fresh nonce per attempt and retry when the derived value is
  out of range; this keeps the API fallible only for real failures.
- **Unknown-ordering checks**: SM2 uses the "reject the identity element"
  defence from GM/T 0003.5-style guidance rather than the optional
  public-key-infinity encodings.

## Not implemented

Nothing from the GM/T feature list is outstanding: SM3 CMAC/HKDF/PBKDF2/XOF,
SM4 CFB/OFB/CCM/KW, SM2 X.509/CRL/CSR/PKCS#8/SPKI and SM9 batch verification all
shipped in v0.3.0. The one item knowingly left empty is **SM9 certificate
formats** — no GM/T standard defines one, so identities are raw byte strings and
only the GmSSL key PEM encodings are supported (see [interop.md](interop.md)).

Remaining work against the roadmap is a third-party audit and formal
verification (`ROADMAP.md` Phase 5); the SM2 field arithmetic is the one
performance gap left versus GmSSL's assembly.
