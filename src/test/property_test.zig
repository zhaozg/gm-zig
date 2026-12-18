//! Property-based tests with a fixed seed: every test runs the same
//! pseudo-random inputs on every machine, so a failure is always reproducible.
//!
//! These complement the fixed test vectors: they check algebraic and
//! structural properties (`decrypt(encrypt(m)) == m`, `verify(sign(m)) == true`,
//! both key-exchange sides derive the same key, ...) over random lengths and
//! contents.

const std = @import("std");
const testing = std.testing;

/// Mirrors the public `gmlib` namespace with direct imports so this file stays
/// in the same module as the rest of `src/test/` (see `doc_examples_test.zig`).
const gmlib = struct {
    pub const sm3 = @import("../sm3.zig");
    pub const sm4 = @import("../sm4.zig");
    pub const zuc = @import("../zuc.zig");
    pub const sm2 = @import("../sm2.zig");
    pub const secure = @import("../secure.zig");
};

/// Deterministic PRNG (fixed seed) - this is test-only randomness, never a
/// secret, which is why it is allowed here and not in the library modules.
fn prng() std.Random.DefaultPrng {
    return std.Random.DefaultPrng.init(0x5ec_2a11_77e5_1234);
}

fn randomLower(r: std.Random, buf: []u8) void {
    for (buf) |*b| b.* = 'a' + r.uintLessThan(u8, 26);
}

// ---------------------------------------------------------------------------
// SM3
// ---------------------------------------------------------------------------

test "property: SM3 streaming equals one-shot for random splits" {
    var rng_state = prng();
    const r = rng_state.random();

    var msg_buf: [257]u8 = undefined;
    var round: usize = 0;
    while (round < 16) : (round += 1) {
        const len = r.uintAtMost(usize, msg_buf.len);
        const msg = msg_buf[0..len];
        r.bytes(msg);

        const one_shot = gmlib.sm3.hash(msg);

        var hasher = gmlib.sm3.SM3.init(.{});
        var offset: usize = 0;
        while (offset < msg.len) {
            const take = @min(r.uintAtMost(usize, 37), msg.len - offset);
            hasher.update(msg[offset .. offset + take]);
            offset += take;
        }
        const streamed = hasher.finalResult();
        try testing.expectEqualSlices(u8, &one_shot, &streamed);
    }
}

test "property: SM3 differs for distinct messages" {
    var rng_state = prng();
    const r = rng_state.random();

    var a: [64]u8 = undefined;
    var b: [64]u8 = undefined;
    var round: usize = 0;
    while (round < 32) : (round += 1) {
        r.bytes(&a);
        @memcpy(&b, &a);
        // Flip one random bit so the messages are guaranteed distinct.
        b[r.uintLessThan(usize, 64)] ^= @as(u8, 1) << @as(u3, @intCast(r.uintLessThan(u8, 8)));
        try testing.expect(!std.mem.eql(u8, &a, &b));
        try testing.expect(!std.mem.eql(u8, &gmlib.sm3.hash(&a), &gmlib.sm3.hash(&b)));
    }
}

test "property: SM3 HMAC is sensitive to key and message" {
    var rng_state = prng();
    const r = rng_state.random();

    var key: [32]u8 = undefined;
    var msg: [32]u8 = undefined;
    r.bytes(&key);
    r.bytes(&msg);

    const base = gmlib.sm3.hmac(&key, &msg);

    var other_key = key;
    other_key[0] ^= 0x01;
    var other_msg = msg;
    other_msg[31] ^= 0x80;

    try testing.expect(!std.mem.eql(u8, &base, &gmlib.sm3.hmac(&other_key, &msg)));
    try testing.expect(!std.mem.eql(u8, &base, &gmlib.sm3.hmac(&key, &other_msg)));
}

// ---------------------------------------------------------------------------
// SM4
// ---------------------------------------------------------------------------

test "property: SM4-ECB/CBC/CTR/XTS round-trip random data" {
    var rng_state = prng();
    const r = rng_state.random();

    const key = r.array(u8, 16);
    const iv = r.array(u8, 16);
    const xts_key = r.array(u8, 32);

    var plain: [256]u8 = undefined;
    var cipher: [256]u8 = undefined;
    var back: [256]u8 = undefined;

    var round: usize = 0;
    while (round < 8) : (round += 1) {
        // ECB, CBC, XTS need whole blocks; CTR takes any length.
        const blocks = r.uintAtMost(usize, 15) + 1;
        const len = blocks * 16;
        r.bytes(plain[0..len]);

        const ecb = gmlib.sm4.SM4_ECB.init(&key);
        ecb.encrypt(plain[0..len], cipher[0..len]);
        ecb.decrypt(cipher[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);

        var cbc = gmlib.sm4.SM4_CBC.init(&key, &iv);
        cbc.encrypt(plain[0..len], cipher[0..len]);
        cbc = gmlib.sm4.SM4_CBC.init(&key, &iv);
        cbc.decrypt(cipher[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);

        var ctr = gmlib.sm4.SM4_CTR.init(&key, &iv);
        ctr.encrypt(plain[0..len], cipher[0..len]);
        ctr = gmlib.sm4.SM4_CTR.init(&key, &iv);
        ctr.decrypt(cipher[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);

        const xts = gmlib.sm4.SM4_XTS.init(&xts_key);
        const tweak: u64 = r.int(u64);
        xts.encrypt(tweak, plain[0..len], cipher[0..len]);
        xts.decrypt(tweak, cipher[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);
    }
}

test "property: SM4-CTR round-trips any length (1..=200 bytes)" {
    var rng_state = prng();
    const r = rng_state.random();
    const key = r.array(u8, 16);
    const iv = r.array(u8, 16);

    var plain: [200]u8 = undefined;
    var cipher: [200]u8 = undefined;
    var back: [200]u8 = undefined;

    var len: usize = 1;
    while (len <= plain.len) : (len += 7) {
        r.bytes(plain[0..len]);
        var ctr = gmlib.sm4.SM4_CTR.init(&key, &iv);
        ctr.encrypt(plain[0..len], cipher[0..len]);
        ctr = gmlib.sm4.SM4_CTR.init(&key, &iv);
        ctr.decrypt(cipher[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);
    }
}

test "property: SM4-GCM authenticates and round-trips random data" {
    var rng_state = prng();
    const r = rng_state.random();
    const key = r.array(u8, 16);

    var plain: [128]u8 = undefined;
    var sealed: [128]u8 = undefined;
    var opened: [128]u8 = undefined;
    var aad: [16]u8 = undefined;

    var round: usize = 0;
    while (round < 6) : (round += 1) {
        const len = r.uintAtMost(usize, plain.len);
        const aad_len = r.uintAtMost(usize, aad.len);
        r.bytes(plain[0..len]);
        r.bytes(aad[0..aad_len]);
        const nonce = r.array(u8, 12);

        const gcm = gmlib.sm4.SM4_GCM.init(&key);
        var tag: [16]u8 = undefined;
        gcm.encrypt(&nonce, plain[0..len], aad[0..aad_len], sealed[0..len], &tag);
        try testing.expect(gcm.decrypt(&nonce, sealed[0..len], aad[0..aad_len], &tag, opened[0..len]));
        try testing.expectEqualSlices(u8, plain[0..len], opened[0..len]);

        // Any flipped ciphertext bit must fail authentication.
        if (len > 0) {
            var tampered = tag;
            tampered[r.uintLessThan(usize, 16)] ^= 0x01;
            try testing.expect(!gcm.decrypt(&nonce, sealed[0..len], aad[0..aad_len], &tampered, opened[0..len]));
        }
    }
}

// ---------------------------------------------------------------------------
// ZUC
// ---------------------------------------------------------------------------

test "property: ZUC crypt is an involution on random data" {
    var rng_state = prng();
    const r = rng_state.random();
    const key = r.array(u8, 16);
    const iv = r.array(u8, 16);

    var plain: [96]u8 = undefined;
    var cipher: [96]u8 = undefined;
    var back: [96]u8 = undefined;

    var len: usize = 1;
    while (len <= plain.len) : (len += 13) {
        r.bytes(plain[0..len]);
        // ZUC keeps keystream state, so re-initialise for the "decryption" pass
        // (the same key stream XORs the ciphertext back to the plaintext).
        var enc = gmlib.zuc.ZUC.init(&key, &iv);
        defer enc.zeroize();
        enc.crypt(plain[0..len], cipher[0..len]);
        var dec = gmlib.zuc.ZUC.init(&key, &iv);
        defer dec.zeroize();
        dec.crypt(cipher[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);
    }
}

test "property: ZUC EIA3 MAC verifies and rejects tampering" {
    var rng_state = prng();
    const r = rng_state.random();
    const key = r.array(u8, 16);
    const iv = r.array(u8, 16);

    var msg: [64]u8 = undefined;
    const len = r.uintAtMost(usize, msg.len);
    r.bytes(msg[0..len]);

    const mac = gmlib.zuc.ZUC.generateMACWithKey(&key, &iv, msg[0..len]);
    try testing.expect(gmlib.zuc.ZUC.verifyMACWithKey(&key, &iv, msg[0..len], mac));
    try testing.expect(!gmlib.zuc.ZUC.verifyMACWithKey(&key, &iv, msg[0..len], mac ^ 1));
}

// ---------------------------------------------------------------------------
// SM2
// ---------------------------------------------------------------------------

test "property: SM2 sign/verify for random messages" {
    var rng_state = prng();
    const r = rng_state.random();
    const io = testing.io;

    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();
    const options = gmlib.sm2.signature.SignatureOptions{};

    var msg: [80]u8 = undefined;
    var round: usize = 0;
    while (round < 4) : (round += 1) {
        const len = r.uintAtMost(usize, msg.len);
        r.bytes(msg[0..len]);

        const sig = try gmlib.sm2.signature.sign(io, msg[0..len], key_pair.private_key, key_pair.public_key, options);
        try testing.expect(try gmlib.sm2.signature.verify(msg[0..len], sig, key_pair.public_key, options));

        // A signature must not verify for a different message ...
        msg[0] ^= 0x01;
        try testing.expect(!try gmlib.sm2.signature.verify(msg[0..len], sig, key_pair.public_key, options));
        msg[0] ^= 0x01;

        // ... nor when a signature component is perturbed.
        var bad = sig;
        bad.r[31] ^= 0x01;
        try testing.expect(!try gmlib.sm2.signature.verify(msg[0..len], bad, key_pair.public_key, options));
        var bad_s = sig;
        bad_s.s[0] ^= 0x01;
        try testing.expect(!try gmlib.sm2.signature.verify(msg[0..len], bad_s, key_pair.public_key, options));
    }
}

test "property: SM2 encrypt/decrypt round-trips random messages in both formats" {
    var rng_state = prng();
    const r = rng_state.random();
    const io = testing.io;
    const allocator = testing.allocator;

    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();

    const formats = [_]gmlib.sm2.encryption.CiphertextFormat{ .c1c2c3, .c1c3c2 };

    var msg: [96]u8 = undefined;
    var round: usize = 0;
    while (round < 4) : (round += 1) {
        const len = r.uintAtMost(usize, msg.len) + 1; // encryption rejects empty messages
        r.bytes(msg[0..len]);
        const format = formats[round % formats.len];

        const ct = try gmlib.sm2.encryption.encrypt(io, allocator, msg[0..len], key_pair.public_key, format);
        defer ct.deinit(allocator);

        const pt = try gmlib.sm2.encryption.decrypt(allocator, ct, key_pair.private_key);
        defer {
            gmlib.secure.zero(pt);
            allocator.free(pt);
        }
        try testing.expectEqualSlices(u8, msg[0..len], pt);

        // Serialize -> parse -> decrypt must give the same plaintext.
        const encoded = try ct.toBytes(allocator);
        defer allocator.free(encoded);
        const parsed = try gmlib.sm2.encryption.Ciphertext.fromBytes(allocator, encoded, format);
        defer parsed.deinit(allocator);
        const pt2 = try gmlib.sm2.encryption.decrypt(allocator, parsed, key_pair.private_key);
        defer {
            gmlib.secure.zero(pt2);
            allocator.free(pt2);
        }
        try testing.expectEqualSlices(u8, msg[0..len], pt2);
    }
}

test "property: SM2 key exchange agrees for random key lengths" {
    var rng_state = prng();
    const r = rng_state.random();
    const io = testing.io;
    const allocator = testing.allocator;

    var alice = try gmlib.sm2.KeyPair.generate(io);
    defer alice.zeroize();
    var bob = try gmlib.sm2.KeyPair.generate(io);
    defer bob.zeroize();

    var round: usize = 0;
    while (round < 3) : (round += 1) {
        var ctx_a = try gmlib.sm2.key_exchange.KeyExchangeContext.init(io, .initiator, alice.private_key, alice.public_key, "alice");
        defer ctx_a.deinit();
        var ctx_b = try gmlib.sm2.key_exchange.KeyExchangeContext.init(io, .responder, bob.private_key, bob.public_key, "bob");
        defer ctx_b.deinit();

        const ra_bytes = ctx_a.getEphemeralPublicKey();
        const rb_bytes = ctx_b.getEphemeralPublicKey();
        const ra = try gmlib.sm2.SM2.fromSec1(&ra_bytes);
        const rb = try gmlib.sm2.SM2.fromSec1(&rb_bytes);

        const key_len = r.uintAtMost(usize, 64) + 1;
        const with_confirmation = round != 1;

        const result_a = try gmlib.sm2.key_exchange.keyExchangeInitiator(allocator, &ctx_a, bob.public_key, rb, "bob", key_len, with_confirmation);
        defer result_a.deinit(allocator);
        const result_b = try gmlib.sm2.key_exchange.keyExchangeResponder(allocator, &ctx_b, alice.public_key, ra, "alice", key_len, with_confirmation);
        defer result_b.deinit(allocator);

        try testing.expectEqual(key_len, result_a.shared_key.len);
        try testing.expectEqualSlices(u8, result_a.shared_key, result_b.shared_key);

        if (with_confirmation) {
            // Both sides produce a 32-byte confirmation value; the values
            // differ per role (S_A vs S_B), so only their presence and size
            // are asserted here.
            try testing.expectEqual(@as(?[32]u8, result_a.key_confirmation) != null, true);
            try testing.expectEqual(@as(?[32]u8, result_b.key_confirmation) != null, true);
        } else {
            try testing.expect(result_a.key_confirmation == null);
            try testing.expect(result_b.key_confirmation == null);
        }
    }
}

test "property: SM2 DER signature encoding round-trips random (r, s)" {
    var rng_state = prng();
    const r = rng_state.random();
    const allocator = testing.allocator;

    var round: usize = 0;
    while (round < 32) : (round += 1) {
        var r_bytes = r.array(u8, 32);
        var s_bytes = r.array(u8, 32);
        // Leading zeros and high bits set exercise the DER INTEGER rules.
        if (round % 3 == 0) r_bytes[0] = 0x00;
        if (round % 3 == 1) s_bytes[1] = 0xFF;

        const der = try gmlib.sm2.utils.encodeSignatureDER(allocator, r_bytes, s_bytes);
        defer allocator.free(der);
        const decoded = try gmlib.sm2.utils.decodeSignatureDER(der);
        try testing.expectEqualSlices(u8, &r_bytes, &decoded.r);
        try testing.expectEqualSlices(u8, &s_bytes, &decoded.s);
    }
}

test "property: SEC1 point encoding round-trips random scalars" {
    var rng_state = prng();
    const r = rng_state.random();

    var round: usize = 0;
    while (round < 6) : (round += 1) {
        const scalar_bytes = r.array(u8, 32);
        const scalar = gmlib.sm2.SM2.scalar.Scalar.fromBytes(scalar_bytes, .big) catch continue;
        if (scalar.isZero()) continue;
        const point = gmlib.sm2.SM2.basePoint.mul(scalar.toBytes(.big), .big) catch continue;

        const uncompressed = point.toUncompressedSec1();
        const from_unc = try gmlib.sm2.SM2.fromSec1(&uncompressed);
        try testing.expectEqualSlices(u8, &uncompressed, &from_unc.toUncompressedSec1());

        const compressed = point.toCompressedSec1();
        const from_comp = try gmlib.sm2.SM2.fromSec1(&compressed);
        try testing.expectEqualSlices(u8, &uncompressed, &from_comp.toUncompressedSec1());
    }
}
