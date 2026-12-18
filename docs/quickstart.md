# Quickstart

Get from zero to a working SM2/SM3/SM4/SM9/ZUC program in about five minutes.

## 1. Requirements

- **Zig 0.17.x** (the build enforces the minor version):
  `https://ziglang.org/download/`
- Nothing else — no libc, no C toolchain, no system packages.

## 2. Add the dependency

```bash
git clone https://github.com/zhaozg/gm-zig.git
```

In your project's `build.zig.zon`:

```zig
.{
    .name = .my_app,
    .version = "0.1.0",
    .dependencies = .{
        .gmlib = .{ .path = "../gm-zig" },
        // or, once published as a tarball:
        // .gmlib = .{ .url = "https://github.com/zhaozg/gm-zig/archive/refs/tags/v0.1.0.tar.gz", .hash = "..." },
    },
    .paths = .{""},
}
```

and in `build.zig`:

```zig
const gmlib = b.dependency("gmlib", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("gmlib", gmlib.module("gmlib"));
```

## 3. First program

```zig
const std = @import("std");
const gmlib = @import("gmlib");

pub fn main(init: std.process.Init) !void {
    const io = init.io; // needed for randomness (nonces, key generation)
    const allocator = init.gpa;

    // --- SM3 ---
    const digest = gmlib.sm3.hash("hello GM/T");
    std.debug.print("SM3: {x}\n", .{digest});

    // --- SM4-GCM (AEAD: 12-byte nonce, 16-byte tag) ---
    const key = @as([16]u8, @splat(0x2b));
    const nonce = @as([12]u8, @splat(0x01));
    const gcm = gmlib.sm4.SM4_GCM.init(&key);
    var sealed: [5]u8 = undefined;
    var tag: [16]u8 = undefined;
    gcm.encrypt(&nonce, "hello", "", &sealed, &tag);
    var opened: [5]u8 = undefined;
    const ok_gcm = gcm.decrypt(&nonce, &sealed, "", &tag, &opened);
    std.debug.print("SM4-GCM ok: {}\n", .{ok_gcm});

    // --- SM2: keys, signature, encryption ---
    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize(); // wipe the private key when done

    const options = gmlib.sm2.signature.SignatureOptions{};
    const sig = try gmlib.sm2.signature.sign(io, "hello", key_pair.private_key, key_pair.public_key, options);
    const ok_sig = try gmlib.sm2.signature.verify("hello", sig, key_pair.public_key, options);
    std.debug.print("SM2 signature ok: {}\n", .{ok_sig});

    const ct = try gmlib.sm2.encryption.encrypt(io, allocator, "hello", key_pair.public_key, .c1c3c2);
    defer ct.deinit(allocator);
    const pt = try gmlib.sm2.encryption.decrypt(allocator, ct, key_pair.private_key);
    defer {
        gmlib.secure.zero(pt); // plaintext is secret too
        allocator.free(pt);
    }
    std.debug.print("SM2 decrypt: {s}\n", .{pt});

    // --- SM9: identity-based signature and encryption ---
    const sm9 = gmlib.sm9;
    const sign_master = sm9.standard.signMaster(@as(sm9.bn.Fp, 0x123456789abcdef));
    const encrypt_master = sm9.standard.encryptMaster(@as(sm9.bn.Fp, 0xfedcba987654321));

    const alice = "alice@example.com";
    const bob = "bob@example.com";
    const alice_sign_key = try sm9.standard.signUserKey(allocator, sign_master, alice);
    const bob_encrypt_key = try sm9.standard.encryptUserKey(allocator, encrypt_master, bob);

    const sm9_sig = try sm9.standard.sign(allocator, "hello", alice_sign_key, sign_master.public_key, @as(sm9.bn.Fp, 0x2b));
    const ok_sm9 = try sm9.standard.verify(allocator, "hello", sm9_sig, alice, sign_master.public_key);
    std.debug.print("SM9 signature ok: {}\n", .{ok_sm9});

    const sm9_ct = try sm9.standard.encrypt(allocator, "hello", bob, encrypt_master.public_key, @as(sm9.bn.Fp, 0x99));
    defer sm9_ct.deinit();
    const sm9_pt = try sm9.standard.decrypt(allocator, sm9_ct, bob, bob_encrypt_key);
    defer {
        gmlib.secure.zero(sm9_pt);
        allocator.free(sm9_pt);
    }
    std.debug.print("SM9 decrypt: {s}\n", .{sm9_pt});

    // --- ZUC keystream ---
    const zuc_key = @as([16]u8, @splat(0));
    const iv = @as([16]u8, @splat(0));
    var z = gmlib.zuc.ZUC.init(&zuc_key, &iv);
    var ks: [2]u32 = undefined;
    z.generateKeystream(&ks);
    std.debug.print("ZUC keystream: {x} {x}\n", .{ ks[0], ks[1] });
}
```

```bash
zig build run
```

Expected output (keys, nonces and ciphertexts vary per run):

```
SM3: a198e191983f8ab25e591d8e8c29d1c1d424ae5375cd808e7e2b674b4f4c45f4
SM4-GCM ok: true
SM2 signature ok: true
SM2 decrypt: hello
SM9 signature ok: true
SM9 decrypt: hello
ZUC keystream: 27bede74 18082da
```

### Keys, certificates and requests

```zig
const keys = gmlib.sm2.keys;
const x509 = gmlib.sm2.x509;

// PKCS#8 private key / SPKI public key (DER and PEM, OpenSSL-compatible).
const pem_key = try keys.encodePrivateKeyPem(allocator, key_pair.private_key);
defer allocator.free(pem_key);

var decoded = try keys.decodePrivateKeyPem(allocator, pem_key);
defer decoded.deinit(allocator); // clears the private key

// A self-signed X.509 v3 certificate signed with SM2-with-SM3.
const name = try x509.encodeName(allocator, &.{
    .{ .kind = .country, .value = "CN" },
    .{ .kind = .common_name, .value = "example.test" },
});
defer allocator.free(name);

const cert_der = try (x509.CertificateBuilder{
    .allocator = allocator,
    .serial = &[_]u8{ 0x01 },
    .issuer = name,
    .subject = name,
    .not_before = 1_797_598_099,
    .not_after = 1_829_134_099,
}).toDer(init.io, key_pair);
defer allocator.free(cert_der);

const cert = try x509.Certificate.parse(cert_der);
const trusted = try cert.verify(cert.subject_public_key);
```

`openssl verify -CAfile cert.pem cert.pem` accepts the result (the builder signs
with the empty SM2 identity, which is what OpenSSL uses for X.509 — see
[interop.md](interop.md)). CRLs (`x509.Crl`) and PKCS#10 requests
(`x509.CsrBuilder`) follow the same pattern.

For batch hashing, `sm3.hashMany` runs `sm3.simd_lanes` messages through one
vectorised compression function (all messages must have the same length):

```zig
var digests: [4][32]u8 = undefined;
try gmlib.sm3.hashMany(&.{ msg_a, msg_b, msg_c, msg_d }, &digests);
```

Add a `subjectAltName` when the certificate names hosts, and check a peer with
`verifyHostName` (the matching is `std.crypto.Certificate.Parsed.verifyHostName`,
so it agrees with `openssl verify -verify_hostname`):

```zig
const san = try x509.subjectAltNameValue(allocator, &.{
    .{ .dns = "api.example.test" },
    .{ .dns = "*.internal.example.test" },
    .{ .ip = &[_]u8{ 192, 0, 2, 10 } },
});
defer allocator.free(san);
// ... pass `.{ .kind = .subject_alt_name, .value = san }` in `.extensions`
const matches = try cert.verifyHostName("api.example.test"); // true
```

## 4. Rules of thumb

- **`io` is only for randomness.** `KeyPair.generate`, `sign`, `encrypt`,
  `KeyExchangeContext.init` take a `std.Io` to draw nonces from the system
  CSPRNG. Pass the `init.io` you already have.
- **`verify` returns `bool`, not an error** for a bad signature/tag. It only
  errors on malformed input. `sm4.SM4_GCM.decrypt` and `zuc.ZUC.verifyMAC`
  behave the same way.
- **A `KeyPair`'s public key is affine.** `KeyPair.generate` and
  `fromPrivateKey` normalise it once (`SM2.toAffine`), so the `Z_A` user hash
  of every later signature, verification or SEC1 export reads the coordinates
  without a field inversion. A point you computed yourself with `mul` is
  Jacobian; call `.toAffine()` on it if you will reuse it.
- **A key that signs repeatedly should keep a `Signer`.** `signature.sign`
  computes `(1 + d)^-1 mod n` on every call (one scalar inversion);
  `signature.Signer.init(private_key)` caches it and `signer.deinit()` wipes
  it, which saves ~10 µs of every signature after the first. See
  [performance.md](performance.md) for the measurement.
- **Wipe what you own.** `zeroize()` on `KeyPair` and any key you hold;
  `secure.zero(buf)` before freeing a buffer that held plaintext or a shared
  secret. `Ciphertext.deinit`, `KeyExchangeResult.deinit` and `Ciphertext`
  cleanup in SM9 already wipe for you.
- **Errors are one taxonomy.** Every public error is a subset of
  `gmlib.GmError`, so `catch |err| switch (err) { ... }` can handle them
  uniformly. See [architecture.md](architecture.md#error-model).

## 5. Working in the repository

```bash
zig build                      # build the demo CLI -> zig-out/bin/gm
zig build test --summary all   # 200+ tests (integration + property + fuzz corpus)
zig build docs                 # HTML API docs -> zig-out/docs/api/index.html
zig build bench                # zBench suite (./zig-out/bin/bench --list)
bash scripts/ct_lint.sh        # constant-time invariants
bash scripts/security_lint.sh  # randomness / secret-handling invariants
python3 scripts/doc_lint.py    # every public declaration must be documented
zig fmt --check build.zig src  # formatting
```

## 6. Where to go next

- [architecture.md](architecture.md) — module layout, error model, data flow
- [security.md](security.md) — what is wiped, what is constant-time, what is not
- [standards.md](standards.md) — GM/T compliance matrix and test-vector coverage
- [interop.md](interop.md) — byte-level conventions when talking to GmSSL etc.
- [performance.md](performance.md) — benchmark numbers and bottlenecks
- [../CHANGELOG.md](../CHANGELOG.md) — what changed in each release
