//! The code samples from the module doc comments (`//!` blocks), compiled and
//! executed as tests so the documentation cannot drift from the API.

const std = @import("std");

/// Mirrors the public `gmlib` namespace (`src/root.zig`) with direct imports so
/// that this file stays in the same module as the rest of `src/test/`.
const gmlib = struct {
    pub const sm3 = @import("../sm3.zig");
    pub const sm4 = @import("../sm4.zig");
    pub const sm2 = @import("../sm2.zig");
    pub const zuc = @import("../zuc.zig");
    pub const secure = @import("../secure.zig");
    pub const random = @import("../random.zig");
};

test "sm3 example" {
    const digest = gmlib.sm3.hash("abc");
    var h = gmlib.sm3.SM3.init(.{});
    h.update("a");
    h.update("bc");
    const streamed = h.finalResult();
    try std.testing.expectEqualSlices(u8, &digest, &streamed);
    _ = gmlib.sm3.hmac("key", "message");
}

test "sm4 example" {
    const key = @as([16]u8, @splat(0x01));
    var ecb = gmlib.sm4.SM4_ECB.init(&key);
    var ciphertext: [16]u8 = undefined;
    var plaintext: [16]u8 = undefined;
    const block = @as([16]u8, @splat(0x42));
    ecb.encrypt(&block, &ciphertext);
    ecb.decrypt(&ciphertext, &plaintext);

    const gcm = gmlib.sm4.SM4_GCM.init(&key);
    const nonce = @as([12]u8, @splat(0));
    var tag: [16]u8 = undefined;
    var sealed: [5]u8 = undefined;
    var opened: [5]u8 = undefined;
    gcm.encrypt(&nonce, "hello", "aad", &sealed, &tag);
    const ok = gcm.decrypt(&nonce, &sealed, "aad", &tag, &opened);
    try std.testing.expect(ok);
}

test "zuc example" {
    const key = @as([16]u8, @splat(0));
    const iv = @as([16]u8, @splat(0));
    var z = gmlib.zuc.ZUC.init(&key, &iv);
    var keystream: [2]u32 = undefined;
    z.generateKeystream(&keystream);
    const mac = gmlib.zuc.ZUC.generateMACWithKey(&key, &iv, "message");
    const ok = gmlib.zuc.ZUC.verifyMACWithKey(&key, &iv, "message", mac);
    try std.testing.expect(ok);
}

test "sm2 signature example" {
    const io = std.testing.io;
    const key_pair = try gmlib.sm2.KeyPair.generate(io);
    const options = gmlib.sm2.signature.SignatureOptions{};
    const sig = try gmlib.sm2.signature.sign(io, "message", key_pair.private_key, key_pair.public_key, options);
    const ok = try gmlib.sm2.signature.verify("message", sig, key_pair.public_key, options);
    try std.testing.expect(ok);
}

test "sm2 encryption example" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const key_pair = try gmlib.sm2.KeyPair.generate(io);
    const ciphertext = try gmlib.sm2.encryption.encrypt(io, allocator, "secret", key_pair.public_key, .c1c3c2);
    defer ciphertext.deinit(allocator);
    const plaintext = try gmlib.sm2.encryption.decrypt(allocator, ciphertext, key_pair.private_key);
    defer {
        gmlib.secure.zero(plaintext);
        allocator.free(plaintext);
    }
    try std.testing.expectEqualStrings("secret", plaintext);
}

test "sm2 key exchange example" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const alice = try gmlib.sm2.KeyPair.generate(io);
    const bob = try gmlib.sm2.KeyPair.generate(io);

    var ctx_a = try gmlib.sm2.key_exchange.KeyExchangeContext.init(io, .initiator, alice.private_key, alice.public_key, "alice");
    defer ctx_a.deinit();
    var ctx_b = try gmlib.sm2.key_exchange.KeyExchangeContext.init(io, .responder, bob.private_key, bob.public_key, "bob");
    defer ctx_b.deinit();

    const ra_bytes = ctx_a.getEphemeralPublicKey();
    const rb_bytes = ctx_b.getEphemeralPublicKey();
    const ra = try gmlib.sm2.SM2.fromSec1(&ra_bytes);
    const rb = try gmlib.sm2.SM2.fromSec1(&rb_bytes);

    const result_a = try gmlib.sm2.key_exchange.keyExchangeInitiator(allocator, &ctx_a, bob.public_key, rb, "bob", 16, true);
    defer result_a.deinit(allocator);
    const result_b = try gmlib.sm2.key_exchange.keyExchangeResponder(allocator, &ctx_b, alice.public_key, ra, "alice", 16, true);
    defer result_b.deinit(allocator);
    try std.testing.expectEqualSlices(u8, result_a.shared_key, result_b.shared_key);
}

test "sm2 utils example" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const key = try gmlib.sm2.utils.kdf(allocator, "shared secret", 32);
    defer {
        gmlib.secure.zero(key);
        allocator.free(key);
    }
    const key_pair = try gmlib.sm2.KeyPair.generate(io);
    const coords = key_pair.getPublicKeyCoordinates();
    const za = gmlib.sm2.utils.computeUserHash("1234567812345678", coords.x, coords.y);
    _ = za;
}

test "sm2 group example" {
    var secret_scalar = @as([32]u8, @splat(0));
    secret_scalar[31] = 1;
    const point = try gmlib.sm2.SM2.basePoint.mul(secret_scalar, .big);
    const sec1 = point.toUncompressedSec1();
    const round_trip = try gmlib.sm2.SM2.fromSec1(&sec1);
    _ = round_trip;
}

test "random example" {
    const io = std.testing.io;
    var nonce: [16]u8 = undefined;
    gmlib.random.bytes(io, &nonce);
}
