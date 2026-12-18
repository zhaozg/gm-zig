//! Allocator-heavy API exercise for the memory-leak check.
//!
//! Every test here drives an API that allocates and frees internally (or hands
//! ownership to the caller) and uses `std.testing.allocator`, which fails the
//! test on any leak. `zig build valgrind` compiles this file as its own test
//! binary and runs it under `valgrind --leak-check=full`, so the same checks
//! are also verified against the system allocator rather than only Zig's
//! GeneralPurposeAllocator.

const std = @import("std");
const testing = std.testing;

/// Direct imports keep this file usable both as part of `src/test.zig` and as
/// the root of its own test binary (`zig build valgrind`).
const gmlib = struct {
    /// SM3 hash (see `src/sm3.zig`).
    pub const sm3 = @import("sm3.zig");
    /// SM4 block cipher (see `src/sm4.zig`).
    pub const sm4 = @import("sm4.zig");
    /// ZUC stream cipher (see `src/zuc.zig`).
    pub const zuc = @import("zuc.zig");
    /// SM2 public-key cryptography (see `src/sm2.zig`).
    pub const sm2 = @import("sm2.zig");
    /// SM9 identity-based cryptography (see `src/sm9.zig`).
    pub const sm9 = @import("sm9.zig");
    /// Zeroing and constant-time helpers (see `src/secure.zig`).
    pub const secure = @import("secure.zig");
    /// DER and PEM codecs (see `src/der.zig`, `src/pem.zig`).
    pub const der = @import("der.zig");
    /// PEM codec (see `src/pem.zig`).
    pub const pem = @import("pem.zig");
};

test "leak: SM2 KDF and its error path" {
    const allocator = testing.allocator;
    const key = try gmlib.sm2.utils.kdf(allocator, "shared secret material", 48);
    defer {
        gmlib.secure.zero(key);
        allocator.free(key);
    }
    try testing.expectEqual(@as(usize, 48), key.len);

    // Zero length is rejected before any allocation.
    try testing.expectError(error.InvalidLength, gmlib.sm2.utils.kdf(allocator, "z", 0));
}

test "leak: SM2 encryption, decryption and ciphertext serialization" {
    const io = testing.io;
    const allocator = testing.allocator;

    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();

    for ([_]gmlib.sm2.encryption.CiphertextFormat{ .c1c2c3, .c1c3c2 }) |format| {
        const ct = try gmlib.sm2.encryption.encrypt(io, allocator, "allocator exercise", key_pair.public_key, format);
        defer ct.deinit(allocator);

        const bytes = try ct.toBytes(allocator);
        defer allocator.free(bytes);

        const parsed = try gmlib.sm2.encryption.Ciphertext.fromBytes(allocator, bytes, format);
        defer parsed.deinit(allocator);

        const pt = try gmlib.sm2.encryption.decrypt(allocator, parsed, key_pair.private_key);
        defer {
            gmlib.secure.zero(pt);
            allocator.free(pt);
        }
        try testing.expectEqualStrings("allocator exercise", pt);
    }

    // Truncated ciphertext: the parse fails without leaking the partial buffer.
    try testing.expectError(error.InvalidLength, gmlib.sm2.encryption.Ciphertext.fromBytes(allocator, "short", .c1c2c3));
}

test "leak: SM2 decryption with a tampered MAC frees the plaintext buffer" {
    const io = testing.io;
    const allocator = testing.allocator;

    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();

    const ct = try gmlib.sm2.encryption.encrypt(io, allocator, "tamper me", key_pair.public_key, .c1c2c3);
    defer ct.deinit(allocator);

    // Flip a bit of C2 so C3 verification fails after the plaintext is derived.
    var tampered = ct;
    tampered.c2 = try allocator.dupe(u8, ct.c2);
    defer allocator.free(tampered.c2);
    tampered.c2[0] ^= 0x01;

    // `decrypt` clears and frees the derived buffer on `InvalidMac`.
    try testing.expectError(error.InvalidMac, gmlib.sm2.encryption.decrypt(allocator, tampered, key_pair.private_key));
}

test "leak: SM2 key exchange results are released by deinit" {
    const io = testing.io;
    const allocator = testing.allocator;

    var alice = try gmlib.sm2.KeyPair.generate(io);
    defer alice.zeroize();
    var bob = try gmlib.sm2.KeyPair.generate(io);
    defer bob.zeroize();

    var ctx_a = try gmlib.sm2.key_exchange.KeyExchangeContext.init(io, .initiator, alice.private_key, alice.public_key, "alice");
    defer ctx_a.deinit();
    var ctx_b = try gmlib.sm2.key_exchange.KeyExchangeContext.init(io, .responder, bob.private_key, bob.public_key, "bob");
    defer ctx_b.deinit();

    const ra_bytes = ctx_a.getEphemeralPublicKey();
    const rb_bytes = ctx_b.getEphemeralPublicKey();
    const ra = try gmlib.sm2.SM2.fromSec1(&ra_bytes);
    const rb = try gmlib.sm2.SM2.fromSec1(&rb_bytes);

    const result_a = try gmlib.sm2.key_exchange.keyExchangeInitiator(allocator, &ctx_a, bob.public_key, rb, "bob", 32, true);
    defer result_a.deinit(allocator);
    const result_b = try gmlib.sm2.key_exchange.keyExchangeResponder(allocator, &ctx_b, alice.public_key, ra, "alice", 32, true);
    defer result_b.deinit(allocator);

    try testing.expectEqualSlices(u8, result_a.shared_key, result_b.shared_key);

    // The error path (wrong role) must not allocate anything.
    try testing.expectError(error.InvalidRole, gmlib.sm2.key_exchange.keyExchangeInitiator(allocator, &ctx_b, alice.public_key, ra, "alice", 32, true));
}

test "leak: SM2 DER signature encoding" {
    const allocator = testing.allocator;
    const r = @as([32]u8, @splat(0x11));
    const s = @as([32]u8, @splat(0x22));

    const der = try gmlib.sm2.utils.encodeSignatureDER(allocator, r, s);
    defer allocator.free(der);
    const decoded = try gmlib.sm2.utils.decodeSignatureDER(der);
    try testing.expectEqualSlices(u8, &r, &decoded.r);
    try testing.expectEqualSlices(u8, &s, &decoded.s);

    // Malformed DER must error without leaking.
    try testing.expectError(error.InvalidSignature, gmlib.sm2.utils.decodeSignatureDER(&[_]u8{ 0x30, 0x00 }));
}

test "leak: SM9 key extraction, signature and encryption" {
    const allocator = testing.allocator;
    const standard = gmlib.sm9.standard;

    const sign_master = standard.signMaster(0x1234);
    const encrypt_master = standard.encryptMaster(0x5678);

    const sign_key = try standard.signUserKey(allocator, sign_master, "alice@example.com");
    const enc_key = try standard.encryptUserKey(allocator, encrypt_master, "bob@example.com");

    const sig = try standard.sign(allocator, "sm9", sign_key, sign_master.public_key, 0x42);
    try testing.expect(try standard.verify(allocator, "sm9", sig, "alice@example.com", sign_master.public_key));

    const ct = try standard.encrypt(allocator, "sm9 message", "bob@example.com", encrypt_master.public_key, 0x43);
    defer ct.deinit();

    const pt = try standard.decrypt(allocator, ct, "bob@example.com", enc_key);
    defer {
        gmlib.secure.zero(pt);
        allocator.free(pt);
    }
    try testing.expectEqualStrings("sm9 message", pt);

    // Rejected inputs allocate nothing.
    try testing.expectError(error.InvalidIdentity, standard.signUserKey(allocator, sign_master, ""));
    try testing.expectError(error.InvalidNonce, standard.encrypt(allocator, "x", "bob@example.com", encrypt_master.public_key, 0));
}

test "leak: SM3/SM4/ZUC helpers allocate nothing" {
    _ = testing.allocator;

    const digest = gmlib.sm3.hash("no allocation expected");
    try testing.expect(digest.len == 32);

    const key = @as([16]u8, @splat(0x01));
    const nonce = @as([12]u8, @splat(0));
    const gcm = gmlib.sm4.SM4_GCM.init(&key);
    var sealed: [3]u8 = undefined;
    var opened: [3]u8 = undefined;
    var tag: [16]u8 = undefined;
    gcm.encrypt(&nonce, "abc", "", &sealed, &tag);
    try testing.expect(gcm.decrypt(&nonce, &sealed, "", &tag, &opened));

    const zuc_key = @as([16]u8, @splat(0));
    const iv = @as([16]u8, @splat(0));
    var z = gmlib.zuc.ZUC.init(&zuc_key, &iv);
    defer z.zeroize();
    var stream: [4]u32 = undefined;
    z.generateKeystream(&stream);
    try testing.expect(stream[0] != 0 or stream[1] != 0 or stream[2] != 0 or stream[3] != 0);
}

test "leak: SM3 key-derivation helpers" {
    const allocator = testing.allocator;

    const okm = try gmlib.sm3.hkdf(allocator, "salt", "input key material", "info", 42);
    defer allocator.free(okm);
    try testing.expectEqual(@as(usize, 42), okm.len);

    const dk = try gmlib.sm3.pbkdf2(allocator, "password", "salt", 8, 32);
    defer allocator.free(dk);

    // Error paths must not leak.
    try testing.expectError(error.InvalidLength, gmlib.sm3.hkdf(allocator, "s", "i", "", 0));
    try testing.expectError(error.InvalidInput, gmlib.sm3.pbkdf2(allocator, "p", "s", 0, 16));
    try testing.expectError(error.InvalidLength, gmlib.sm3.pbkdf2(allocator, "p", "s", 1, 0));
}

test "leak: SM2 PKCS#8 / SPKI / X.509 encoders and parsers" {
    const allocator = testing.allocator;
    const io = testing.io;
    const x509 = gmlib.sm2.x509;
    const keys = gmlib.sm2.keys;

    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();

    const priv_der = try keys.encodePrivateKeyDer(allocator, key_pair.private_key);
    defer {
        gmlib.secure.zero(priv_der);
        allocator.free(priv_der);
    }
    var decoded = try keys.decodePrivateKeyDer(allocator, priv_der);
    defer decoded.deinit(allocator);

    const priv_pem = try keys.encodePrivateKeyPem(allocator, key_pair.private_key);
    defer {
        gmlib.secure.zero(priv_pem);
        allocator.free(priv_pem);
    }
    var pem_key = try keys.decodePrivateKeyPem(allocator, priv_pem);
    defer pem_key.deinit(allocator);

    const pub_sec1 = key_pair.getPublicKeyUncompressed();
    const pub_pem = try keys.encodePublicKeyPem(allocator, &pub_sec1);
    defer allocator.free(pub_pem);
    var pub_block = try keys.decodePublicKeyPem(allocator, pub_pem);
    defer pub_block.deinit(allocator);

    const name = try x509.encodeName(allocator, &.{
        .{ .kind = .country, .value = "CN" },
        .{ .kind = .common_name, .value = "leak check" },
    });
    defer allocator.free(name);

    const basic = try x509.basicConstraintsValue(allocator, true, 0);
    defer allocator.free(basic);
    const usage = try x509.keyUsageValue(allocator, 0x8000);
    defer allocator.free(usage);
    const key_id = try x509.keyIdentifierValue(allocator, &@as([20]u8, @splat(0x11)));
    defer allocator.free(key_id);
    const eku = try x509.extKeyUsageValue(allocator, true, true);
    defer allocator.free(eku);

    const builder = x509.CertificateBuilder{
        .allocator = allocator,
        .serial = &[_]u8{ 0x01, 0x02 },
        .issuer = name,
        .subject = name,
        .not_before = 1_797_598_099,
        .not_after = 1_829_134_099,
        .extensions = &.{
            .{ .kind = .basic_constraints, .critical = true, .value = basic },
            .{ .kind = .key_usage, .critical = true, .value = usage },
            .{ .kind = .subject_key_identifier, .value = key_id },
        },
    };

    const cert_der = try builder.toDer(io, key_pair);
    defer allocator.free(cert_der);
    const cert = try x509.Certificate.parse(cert_der);
    try testing.expect(try cert.verify(&pub_sec1));

    const cert_pem = try builder.toPem(io, key_pair);
    defer allocator.free(cert_pem);
    var cert_block = try gmlib.pem.decode(allocator, cert_pem);
    defer cert_block.deinit(allocator);
    _ = try x509.Certificate.parse(cert_block.der);

    const csr_builder = x509.CsrBuilder{
        .allocator = allocator,
        .subject = name,
        .extensions = &.{.{ .kind = .ext_key_usage, .value = eku }},
    };
    const csr_der = try csr_builder.toDer(io, key_pair);
    defer allocator.free(csr_der);
    const csr = try x509.Csr.parse(csr_der);
    try testing.expect(try csr.verify());

    const csr_pem = try csr_builder.toPem(io, key_pair);
    defer allocator.free(csr_pem);

    // Error paths: a bad builder input must not leak the temporary buffers.
    const bad = x509.CertificateBuilder{
        .allocator = allocator,
        .serial = "",
        .issuer = name,
        .subject = name,
        .not_before = 0,
        .not_after = 1,
    };
    try testing.expectError(error.InvalidInput, bad.toDer(io, key_pair));
    try testing.expectError(error.InvalidEncoding, x509.Certificate.parse("garbage"));
    try testing.expectError(error.InvalidEncoding, gmlib.pem.decode(allocator, "not pem"));
}

test "leak: SM9 batch verification" {
    const allocator = testing.allocator;
    const standard = gmlib.sm9.standard;

    const master = standard.signMaster(0x77);
    const user_key = try standard.signUserKey(allocator, master, "batch@example.com");
    const sig = try standard.sign(allocator, "batch message", user_key, master.public_key, 0x1234);

    const items = [_]standard.VerifyItem{
        .{ .message = "batch message", .signature = sig, .id = "batch@example.com" },
        .{ .message = "other message", .signature = sig, .id = "batch@example.com" },
    };
    const results = try standard.verifyBatch(allocator, &items, master.public_key);
    defer allocator.free(results);
    try testing.expect(results[0]);
    try testing.expect(!results[1]);
}
