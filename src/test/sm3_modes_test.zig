//! Tests for the SM3-based constructions added in Phase 3: CMAC, HKDF,
//! PBKDF2 and the counter-mode XOF.
//!
//! The expected values were produced with an independent reference
//! implementation written directly from the specifications (GM/T 0004-2012
//! for SM3, RFC 2104 for HMAC, RFC 5869 for HKDF, RFC 2898 for PBKDF2 and
//! NIST SP 800-38B for the CMAC subkey/block structure) — not with this
//! library — so they catch implementation slips, not just drift.

const std = @import("std");
const testing = std.testing;
const fmt = std.fmt;
const sm3 = @import("../sm3.zig");
const SM3 = sm3.SM3;

/// `n` bytes, each equal to `value`.
fn filled(comptime n: usize, comptime value: u8) [n]u8 {
    return @splat(value);
}

fn expectHex(comptime expected_hex: [:0]const u8, actual: []const u8) !void {
    var expected: [expected_hex.len / 2]u8 = undefined;
    for (&expected, 0..) |*r, i| {
        r.* = fmt.parseInt(u8, expected_hex[2 * i .. 2 * i + 2], 16) catch unreachable;
    }
    try testing.expectEqualSlices(u8, &expected, actual);
}

test "CMAC: reference vectors over short, block-size and long keys" {
    // key = "key", message = "message"
    try expectHex(
        "46e9c91a15dfa9e04c9672105202907225689023c1b4a6a917c51009dc09f088",
        &sm3.cmac("key", "message"),
    );

    // 16-byte key, empty / one-block / exactly-one-block / multi-block messages
    const k16 = filled(16, 'k');
    try expectHex("1971a3114dbfea1ef77dcb70c0bbd8216ea67742c8a2dad1123bc4f563634103", &sm3.cmac(&k16, ""));
    try expectHex("b1eba41140d987d821c6bddf2fdadce1073412cc0d3764d048f017e64015fdb2", &sm3.cmac(&k16, &filled(16, 0x22)));
    try expectHex("393fbdee991b026922f916f4373bb2ff678288eceab3bff58e466601f55b1514", &sm3.cmac(&k16, &filled(64, 0x22)));
    try expectHex("e0255e3e078bd8e8d667ec50d1c4205f4afafc69836e5cecc42ce4132409b93c", &sm3.cmac(&k16, &filled(100, 0x22)));

    // 64-byte key (exactly one block)
    const k64 = filled(64, 'k');
    try expectHex("1dcf55b686863fac97ae59401983dbb29c1be4dabb4bd67f804d4dfb58136f96", &sm3.cmac(&k64, ""));
    try expectHex("1374c3315342889b64a4ff5bc3e60701dc590ae4c545fe4101ca4e9ac82151c4", &sm3.cmac(&k64, &filled(16, 0x22)));
    try expectHex("40a776f86decce8d799b3f4832db469d6b0fc13014afe441f3399548e4bafcc3", &sm3.cmac(&k64, &filled(64, 0x22)));
    try expectHex("5be957c8c55610074b106e9efee977884d821f6edafbc9ea79c5cdfe044ed253", &sm3.cmac(&k64, &filled(100, 0x22)));

    // 76-byte key (longer than the block size, hashed first)
    const k76 = "long-key-that-is-longer-than-the-64-byte-block-size-of-sm3-yes-and-then-some";
    try testing.expectEqual(@as(usize, 76), k76.len);
    try expectHex("324f13b069b77d783e45798112c4b8d8a6a11ad57d88029cdd660ea3b463a906", &sm3.cmac(k76, ""));
    try expectHex("dd51f9f7f2694cb88bcb5fd2029163280d0fa0d0a4b66be9c523d94ef1519ac0", &sm3.cmac(k76, &filled(16, 0x22)));
    try expectHex("ee1ed6436df886f30008e260ddc8df6afe6f55aa7aeee4ed0f9b0ca2a458997e", &sm3.cmac(k76, &filled(64, 0x22)));
    try expectHex("e4609439d110e851ee7926b361b1f020811830af31df3c0fa06632768959bbe0", &sm3.cmac(k76, &filled(100, 0x22)));
}

test "CMAC: streaming matches one-shot for every split point" {
    const msg = filled(200, 0x5a);
    const expected = sm3.cmac("streaming key", &msg);

    var split: usize = 0;
    while (split <= msg.len) : (split += 1) {
        var ctx = sm3.CMAC.init("streaming key");
        defer ctx.zeroize();
        ctx.update(msg[0..split]);
        ctx.update(msg[split..]);
        try testing.expectEqualSlices(u8, &expected, &ctx.finalResult());
    }

    // Byte-at-a-time
    var ctx = sm3.CMAC.init("streaming key");
    defer ctx.zeroize();
    for (msg) |b| ctx.update(&[_]u8{b});
    try testing.expectEqualSlices(u8, &expected, &ctx.finalResult());
}

test "CMAC: key and message sensitivity" {
    const a = sm3.cmac("key-a", "message");
    const b = sm3.cmac("key-b", "message");
    const c = sm3.cmac("key-a", "message!");
    try testing.expect(!std.mem.eql(u8, &a, &b));
    try testing.expect(!std.mem.eql(u8, &a, &c));

    // A message that is exactly a block and the same message with one more
    // byte must not collide: the complete-block and padded paths differ.
    const m64 = filled(64, 0x00);
    const m65 = filled(65, 0x00);
    try testing.expect(!std.mem.eql(u8, &sm3.cmac("k", &m64), &sm3.cmac("k", &m65)));
}

test "HKDF: RFC 5869 style vectors with SM3" {
    // PRK = HMAC-SM3(salt, IKM); an empty salt is 32 zero bytes.
    const ikm = filled(22, 0x0b);
    const zero_salt = filled(32, 0);
    const prk = sm3.hkdfExtract(&zero_salt, &ikm);
    try expectHex("004fc37143377d072d74e82ff480e8d7937ec607411bc1ec65dd34401871ff9c", &prk);
    try testing.expectEqualSlices(u8, &prk, &sm3.hkdfExtract("", &ikm));

    const info = [_]u8{ 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };
    var okm: [42]u8 = undefined;
    try sm3.hkdfExpand(&prk, &info, &okm);
    try expectHex("8919b9983aa351b2acd63a3c25f170fc64e2b468675cc4e41b0242f5a269287fc6e2f85ea601e1df8b5e", &okm);

    // The first block of the stream is HMAC(PRK, info || 0x01) (RFC 5869).
    var first: [32]u8 = undefined;
    try sm3.hkdfExpand(&prk, &info, &first);
    try testing.expectEqualSlices(u8, okm[0..32], &first);
}

test "HKDF: allocating helper and length checks" {
    const allocator = testing.allocator;
    const okm = try sm3.hkdf(allocator, "salt", "ikm", "info", 32);
    defer allocator.free(okm);

    const prk = sm3.hkdfExtract("salt", "ikm");
    var expected: [32]u8 = undefined;
    try sm3.hkdfExpand(&prk, "info", &expected);
    try testing.expectEqualSlices(u8, &expected, okm);

    try testing.expectError(error.InvalidLength, sm3.hkdfExpand(&prk, "info", &[_]u8{}));
    try testing.expectError(error.InvalidLength, sm3.hkdf(allocator, "salt", "ikm", "", 0));
    try testing.expectError(error.InvalidLength, sm3.hkdf(allocator, "salt", "ikm", "", 255 * 32 + 1));
}

test "PBKDF2-HMAC-SM3: reference vectors" {
    try expectPbkdf2(4096, 32, "b6e8f2074c87432b78f62e5ced980fdff89e86af2f693dab1638e2b3683045dd");
    try expectPbkdf2(1, 40, "4612f922a1fdcefaf4312fc6f8f3322b489cbf24f2ea361b44c2bd8fa2c6dcb0e2bea084418ffb4f");
}

fn expectPbkdf2(iterations: usize, dk_len: usize, comptime expected_hex: [:0]const u8) !void {
    const allocator = testing.allocator;
    const dk = try sm3.pbkdf2(allocator, "password", "salt", iterations, dk_len);
    defer allocator.free(dk);
    try testing.expectEqual(dk_len, dk.len);
    try expectHex(expected_hex, dk);

    // Re-derive into a caller buffer: the two paths must agree.
    const buf = try allocator.alloc(u8, dk_len);
    defer allocator.free(buf);
    try sm3.pbkdf2Into("password", "salt", iterations, buf);
    try testing.expectEqualSlices(u8, dk, buf);
}

test "PBKDF2: argument checks and multi-block output" {
    const allocator = testing.allocator;
    try testing.expectError(error.InvalidInput, sm3.pbkdf2(allocator, "p", "s", 0, 16));
    try testing.expectError(error.InvalidLength, sm3.pbkdf2(allocator, "p", "s", 1, 0));

    const dk = try sm3.pbkdf2(allocator, "password", "salt", 2, 100);
    defer allocator.free(dk);
    try testing.expectEqual(@as(usize, 100), dk.len);
    // Not all-zero and not all-equal blocks
    try testing.expect(!std.mem.eql(u8, dk[0..32], dk[32..64]));
}

test "XOF: counter-mode output stream" {
    var x = sm3.Xof.init(.{});
    x.update("abc");
    var out: [64]u8 = undefined;
    x.squeeze(&out);
    try expectHex(
        "7825e199bad6bad9ec8fee41ff68996477bbeddd8bea51d0ca1cc0d6630599d1a03dfdfc72a1e691f82815ed2eae99ec51e9d81295e3ad8e5cae35a723290ee8",
        &out,
    );

    // Squeezing in small pieces must produce the same stream.
    var y = sm3.Xof.init(.{});
    y.update("abc");
    var chunked: [64]u8 = undefined;
    y.squeeze(chunked[0..7]);
    y.squeeze(chunked[7..40]);
    y.squeeze(chunked[40..]);
    try testing.expectEqualSlices(u8, &out, &chunked);

    // Chunked input hashing
    var z = sm3.Xof.init(.{});
    z.update("a");
    z.update("bc");
    var out2: [64]u8 = undefined;
    z.squeeze(&out2);
    try testing.expectEqualSlices(u8, &out, &out2);
}

test "SM3 constructions: no leaks" {
    const allocator = testing.allocator;
    const dk = try sm3.pbkdf2(allocator, "password", "salt", 3, 48);
    allocator.free(dk);
    const okm = try sm3.hkdf(allocator, "salt", "ikm", "info", 48);
    allocator.free(okm);
}
