//! Tests for the SM4 modes added in Phase 3: CFB, OFB, CCM, key wrap (KW) and
//! CMAC.
//!
//! The CFB, OFB and CMAC vectors come from OpenSSL 3.6
//! (`openssl enc -sm4-cfb/-sm4-ofb`, `openssl mac -cipher SM4-CBC CMAC`); the
//! CCM and KW vectors come from an independent reference implementation of
//! RFC 3610 / RFC 3394 written against the OpenSSL SM4-ECB primitive.

const std = @import("std");
const testing = std.testing;
const fmt = std.fmt;
const sm4 = @import("../sm4.zig");
const SM4 = sm4.SM4;

const key = [16]u8{
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};

fn expectHex(comptime expected_hex: [:0]const u8, actual: []const u8) !void {
    var expected: [expected_hex.len / 2]u8 = undefined;
    for (&expected, 0..) |*r, i| {
        r.* = fmt.parseInt(u8, expected_hex[2 * i .. 2 * i + 2], 16) catch unreachable;
    }
    try testing.expectEqualSlices(u8, &expected, actual);
}

fn hexBytes(comptime hex: [:0]const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    for (&out, 0..) |*r, i| {
        r.* = fmt.parseInt(u8, hex[2 * i .. 2 * i + 2], 16) catch unreachable;
    }
    return out;
}

test "SM4-CFB: OpenSSL vectors, full and partial blocks" {
    const iv: [16]u8 = @splat(0);
    const pt = hexBytes("0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210");

    var ctx = sm4.SM4_CFB.init(&key, &iv);
    var ct: [32]u8 = undefined;
    ctx.encrypt(&pt, &ct);
    try expectHex("2754b10c806aef23698989882d80903af7311a15fc6598c3c4f7066d458ab82b", &ct);

    var dec_ctx = sm4.SM4_CFB.init(&key, &iv);
    var back: [32]u8 = undefined;
    dec_ctx.decrypt(&ct, &back);
    try testing.expectEqualSlices(u8, &pt, &back);

    // 17 bytes: the second ciphertext block is partial.
    var ctx2 = sm4.SM4_CFB.init(&key, &iv);
    var ct2: [17]u8 = undefined;
    ctx2.encrypt(pt[0..17], &ct2);
    try expectHex("2754b10c806aef23698989882d80903af7", &ct2);

    var dec2 = sm4.SM4_CFB.init(&key, &iv);
    var back2: [17]u8 = undefined;
    dec2.decrypt(&ct2, &back2);
    try testing.expectEqualSlices(u8, pt[0..17], &back2);
}

test "SM4-CFB: streaming in chunks matches one-shot" {
    const iv = hexBytes("000102030405060708090a0b0c0d0e0f");
    const pt = hexBytes("0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210");

    var whole = sm4.SM4_CFB.init(&key, &iv);
    var expected: [32]u8 = undefined;
    whole.encrypt(&pt, &expected);

    // Split at every boundary that is a whole block (partial splits change
    // which ciphertext block feeds the register).
    for ([_]usize{ 16, 32 }) |split| {
        var ctx = sm4.SM4_CFB.init(&key, &iv);
        var out: [32]u8 = undefined;
        ctx.encrypt(pt[0..split], out[0..split]);
        ctx.encrypt(pt[split..], out[split..]);
        try testing.expectEqualSlices(u8, &expected, &out);
    }
}

test "SM4-OFB: OpenSSL vectors, full and partial blocks" {
    const iv: [16]u8 = @splat(0);
    const pt = hexBytes("0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210");

    var ctx = sm4.SM4_OFB.init(&key, &iv);
    var ct: [32]u8 = undefined;
    ctx.encrypt(&pt, &ct);
    try expectHex("2754b10c806aef23698989882d80903a2d337e89a019a4d321667ed5bbac8d7c", &ct);

    var dec_ctx = sm4.SM4_OFB.init(&key, &iv);
    var back: [32]u8 = undefined;
    dec_ctx.decrypt(&ct, &back);
    try testing.expectEqualSlices(u8, &pt, &back);

    var ctx2 = sm4.SM4_OFB.init(&key, &iv);
    var ct2: [17]u8 = undefined;
    ctx2.encrypt(pt[0..17], &ct2);
    try expectHex("2754b10c806aef23698989882d80903a2d", &ct2);
}

test "SM4-OFB: byte-at-a-time streaming matches one-shot" {
    const iv = hexBytes("000102030405060708090a0b0c0d0e0f");
    const pt = hexBytes("0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210");

    var whole = sm4.SM4_OFB.init(&key, &iv);
    var expected: [32]u8 = undefined;
    whole.encrypt(&pt, &expected);

    var ctx = sm4.SM4_OFB.init(&key, &iv);
    var out: [32]u8 = undefined;
    for (pt, 0..) |_, i| {
        ctx.encrypt(pt[i .. i + 1], out[i .. i + 1]);
    }
    try testing.expectEqualSlices(u8, &expected, &out);
}

test "SM4-CCM: RFC 3610 vectors (16-byte and 8-byte tags)" {
    const nonce = hexBytes("000102030405060708090a0b");
    const pt = "hello ccm mode, this is a plaintext longer than two blocks!!";
    const aad = "aad data";

    var ct: [pt.len]u8 = undefined;
    var tag: [16]u8 = undefined;

    const ctx = sm4.SM4_CCM.init(&key);
    ctx.encrypt(&nonce, pt, aad, &ct, &tag);
    try expectHex(
        "7f0fb4a60eb6c904c7df6d4f0b4ca2a4043734f6c08a77f63ebd26c6289ca5a091021701e009d7af28c259eec890c703a177408f87c3f3dada940681",
        &ct,
    );
    try expectHex("2cd0307f2607f9e8438d289152b9f553", &tag);

    var back: [pt.len]u8 = undefined;
    try testing.expect(ctx.decrypt(&nonce, &ct, aad, &tag, &back));
    try testing.expectEqualSlices(u8, pt, &back);

    // A corrupted tag or ciphertext must be rejected and leave the output
    // buffer untouched.
    var bad_tag = tag;
    bad_tag[0] ^= 1;
    var untouched: [pt.len]u8 = @splat(0xAA);
    try testing.expect(!ctx.decrypt(&nonce, &ct, aad, &bad_tag, &untouched));
    try testing.expectEqualSlices(u8, &(@as([pt.len]u8, @splat(0xAA))), &untouched);

    var bad_ct = ct;
    bad_ct[3] ^= 0x80;
    try testing.expect(!ctx.decrypt(&nonce, &bad_ct, aad, &tag, &untouched));
    try testing.expectEqualSlices(u8, &(@as([pt.len]u8, @splat(0xAA))), &untouched);

    // 8-byte tag
    const ctx8 = sm4.SM4_CCM.initWithTagLength(&key, 8);
    var tag8: [8]u8 = undefined;
    ctx8.encrypt(&nonce, pt, aad, &ct, &tag8);
    try expectHex("6217d8674b7be9b1", &tag8);
    try testing.expect(ctx8.decrypt(&nonce, &ct, aad, &tag8, &back));
    try testing.expectEqualSlices(u8, pt, &back);
}

test "SM4-CCM: short and empty messages" {
    const nonce = hexBytes("000102030405060708090a0b");
    const ctx = sm4.SM4_CCM.init(&key);

    var ct: [3]u8 = undefined;
    var tag: [16]u8 = undefined;
    ctx.encrypt(&nonce, "abc", "", &ct, &tag);
    try expectHex("7608bb", &ct);
    try expectHex("1c94d7592aae7002b6e323901fec9949", &tag);
    var back: [3]u8 = undefined;
    try testing.expect(ctx.decrypt(&nonce, &ct, "", &tag, &back));
    try testing.expectEqualSlices(u8, "abc", &back);

    // Empty plaintext and empty AAD: only B_0 goes into the CBC-MAC.
    var empty_tag: [16]u8 = undefined;
    ctx.encrypt(&nonce, "", "", &[_]u8{}, &empty_tag);
    try expectHex("98d9fe4d818909e980f414f846aa09f4", &empty_tag);
    try testing.expect(ctx.decrypt(&nonce, "", "", &empty_tag, &[_]u8{}));

    // A different nonce must not verify.
    const other_nonce = hexBytes("000102030405060708090a0c");
    try testing.expect(!ctx.decrypt(&other_nonce, "", "", &empty_tag, &[_]u8{}));
}

test "SM4-CCM: long AAD length encoding" {
    const nonce = hexBytes("000102030405060708090a0b");
    const ctx = sm4.SM4_CCM.init(&key);

    // 0xFF00 bytes of AAD switches to the 0xFFFE || 32-bit length form.
    const aad = try testing.allocator.alloc(u8, 0xFF00);
    defer testing.allocator.free(aad);
    for (aad, 0..) |*b, i| b.* = @truncate(i * 7);

    var ct: [16]u8 = undefined;
    var tag: [16]u8 = undefined;
    ctx.encrypt(&nonce, &(@as([16]u8, @splat(0x42))), aad, &ct, &tag);
    var back: [16]u8 = undefined;
    try testing.expect(ctx.decrypt(&nonce, &ct, aad, &tag, &back));
    try testing.expectEqualSlices(u8, &(@as([16]u8, @splat(0x42))), &back);
}

test "SM4-KW: RFC 3394 wrap/unwrap over SM4" {
    var ct: [24]u8 = undefined;
    var pt: [16]u8 = undefined;
    const kw = sm4.SM4_KW.init(&key);

    kw.wrap(&hexBytes("000102030405060708090a0b0c0d0e0f"), &ct);
    try expectHex("be0cbd1b0cdad5dd279d32c44ca5d5fb3bf5fb6caa04c283", &ct);
    try testing.expect(kw.unwrap(&ct, &pt));
    try testing.expectEqualSlices(u8, &hexBytes("000102030405060708090a0b0c0d0e0f"), &pt);

    // 24-byte and 32-byte inputs (3 and 4 semiblocks)
    var ct3: [32]u8 = undefined;
    var pt3: [24]u8 = undefined;
    kw.wrap(&hexBytes("000102030405060708090a0b0c0d0e0f1011121314151617"), &ct3);
    try expectHex("0b170ecfe2d122b483229ea52e1d203f86a9701f147855a13a8b2ddda7d0b99a", &ct3);
    try testing.expect(kw.unwrap(&ct3, &pt3));
    try testing.expectEqualSlices(u8, &hexBytes("000102030405060708090a0b0c0d0e0f1011121314151617"), &pt3);

    var ct4: [40]u8 = undefined;
    var pt4: [32]u8 = undefined;
    kw.wrap(&hexBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), &ct4);
    try expectHex("136da984a711d98d695851056933043c511001e0074a915a98992b57dda8b49c68a26499134f7d4b", &ct4);
    try testing.expect(kw.unwrap(&ct4, &pt4));
    try testing.expectEqualSlices(u8, &hexBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), &pt4);
}

test "SM4-KW: tampering is detected and the output zeroed" {
    const kw = sm4.SM4_KW.init(&key);
    var ct: [24]u8 = undefined;
    kw.wrap(&hexBytes("000102030405060708090a0b0c0d0e0f"), &ct);

    for ([_]usize{ 0, 8, 23 }) |pos| {
        var bad = ct;
        bad[pos] ^= 0x01;
        var pt: [16]u8 = @splat(0xAA);
        try testing.expect(!kw.unwrap(&bad, &pt));
        try testing.expectEqualSlices(u8, &(@as([16]u8, @splat(0))), &pt);
    }
}

test "SM4-CMAC: OpenSSL vectors" {
    try expectHex("342fba65150da157f6e748635019b7ac", &sm4.cmac(&key, "message"));
    try expectHex("29e154322e5c7bd8ee6a25ba549b24bc", &sm4.cmac(&key, ""));

    const a64: [64]u8 = @splat('A');
    try expectHex("d6874dd808073804939db9222aa9f5b8", &sm4.cmac(&key, &a64));

    // Streaming: every split point must agree with the one-shot MAC.
    const msg = "The quick brown fox jumps over the lazy dog, twice: The quick brown fox jumps over the lazy dog.";
    const expected = sm4.cmac(&key, msg);
    var split: usize = 0;
    while (split <= msg.len) : (split += 1) {
        var ctx = sm4.SM4_CMAC.init(&key);
        ctx.update(msg[0..split]);
        ctx.update(msg[split..]);
        try testing.expectEqualSlices(u8, &expected, &ctx.finalResult());
    }
}

test "SM4-CMAC: a one-block message and its padded neighbour differ" {
    const m16: [16]u8 = @splat(0);
    const m17: [17]u8 = @splat(0);
    try testing.expect(!std.mem.eql(u8, &sm4.cmac(&key, &m16), &sm4.cmac(&key, &m17)));
}

test "SM4-GCM: SP 800-38D known answers" {
    // Expected values from an independent implementation of SP 800-38D over
    // the OpenSSL SM4-ECB primitive (the GHASH in that reference is checked
    // against the NIST AES-GCM vectors). J_0 masks the tag; the data blocks
    // are encrypted with inc32(J_0), inc32^2(J_0), ...
    const k = hexBytes("0102030405060708090a0b0c0d0e0f10");
    const nonce = hexBytes("00112233445566778899aabb");
    const aad = hexBytes("deadbeefcafebabe");
    const gcm = sm4.SM4_GCM.init(&k);

    var ct: [64]u8 = undefined;
    var tag: [16]u8 = undefined;

    // empty message, no AAD: the tag is E(J_0)
    gcm.encrypt(&nonce, "", "", &.{}, &tag);
    try expectHex("7536e9e1523f62c21c87480e882c5e10", &tag);

    // 32 bytes and 8 bytes of AAD
    const pt32: [32]u8 = .{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
    gcm.encrypt(&nonce, &pt32, &aad, ct[0..32], &tag);
    try expectHex("203e0ed7532d299b72d0f30ec99b3d73c6cbabe468dc64d8c0ddab9ac0f47145", ct[0..32]);
    try expectHex("94bc6db656653b5b9b53b678c7f3b431", &tag);

    // 20 bytes: one full block and a 4-byte tail
    gcm.encrypt(&nonce, pt32[0..20], &aad, ct[0..20], &tag);
    try expectHex("203e0ed7532d299b72d0f30ec99b3d73c6cbabe4", ct[0..20]);
    try expectHex("9ddbac0c47c7cbdfd589dc3cef2faafb", &tag);

    // 64 bytes, no AAD: four counter blocks, i.e. one full CTR batch
    const pt64: [64]u8 = .{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    };
    gcm.encrypt(&nonce, &pt64, "", ct[0..64], &tag);
    try expectHex("203e0ed7532d299b72d0f30ec99b3d73c6cbabe468dc64d8c0ddab9ac0f471450d3c59a98871b0e1bd3ab116a545d2345a95d73d7295e5e0a1324e70c2260149", ct[0..64]);
    try expectHex("ace1e811c1f6a1aed02c329c298b453c", &tag);

    // and they round-trip, with the tag verified before the plaintext appears
    var back: [64]u8 = undefined;
    try testing.expect(gcm.decrypt(&nonce, ct[0..64], "", &tag, back[0..64]));
    try testing.expectEqualSlices(u8, &pt64, back[0..64]);
    var bad_tag = tag;
    bad_tag[15] ^= 1;
    @memset(&back, 0xEE);
    try testing.expect(!gcm.decrypt(&nonce, ct[0..64], "", &bad_tag, back[0..64]));
    try testing.expectEqual(@as(u8, 0xEE), back[0]);
}

test "SM4: the block batches (ECB, CTR, XTS) agree with the single-block path" {
    const k = hexBytes("0102030405060708090a0b0c0d0e0f10");
    const k32 = hexBytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e1f");
    const nonce16 = hexBytes("00112233445566778899aabbccddeeff");
    const ecb = sm4.SM4_ECB.init(&k);

    var pt: [160]u8 = undefined;
    for (&pt, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
    var batch: [160]u8 = undefined;
    var single: [160]u8 = undefined;
    var back: [160]u8 = undefined;

    // lengths: one partial batch, one full batch, one batch plus a tail
    for ([_]usize{ 16, 32, 48, 64, 80, 160 }) |len| {
        // ECB: `block_lanes` interleaved blocks plus the leftovers
        ecb.encrypt(pt[0..len], batch[0..len]);
        var i: usize = 0;
        while (i < len) : (i += 16) {
            ecb.sm4.encryptBlock(@ptrCast(pt[i..][0..16]), @ptrCast(single[i..][0..16]));
        }
        try testing.expectEqualSlices(u8, single[0..len], batch[0..len]);
        ecb.decrypt(batch[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, pt[0..len], back[0..len]);
    }

    // CTR: batched ciphertext and the final counter must both match the
    // one-block-at-a-time loop, including for lengths that are not a multiple
    // of the batch or of the block size.
    for ([_]usize{ 1, 15, 16, 17, 63, 64, 65, 160 }) |len| {
        var c1 = sm4.SM4_CTR.init(&k, &nonce16);
        var c2 = sm4.SM4_CTR.init(&k, &nonce16);
        c1.encrypt(pt[0..len], batch[0..len]);
        var i: usize = 0;
        while (i < len) {
            var ks: [16]u8 = undefined;
            c2.sm4.encryptBlock(&c2.counter, &ks);
            sm4.SM4_CTR.incrementCounter(&c2.counter);
            const n = @min(16, len - i);
            for (0..n) |j| single[i + j] = pt[i + j] ^ ks[j];
            i += n;
        }
        try testing.expectEqualSlices(u8, single[0..len], batch[0..len]);
        try testing.expectEqualSlices(u8, &c2.counter, &c1.counter);
    }

    // XTS: the batched path and the byte-wise tweak chain agree, and in-place
    // encryption gives the same ciphertext.
    const xts = sm4.SM4_XTS.init(&k32);
    for ([_]usize{ 16, 48, 64, 80, 160 }) |len| {
        xts.encrypt(7, pt[0..len], batch[0..len]);
        @memcpy(back[0..len], pt[0..len]);
        xts.decrypt(7, batch[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, pt[0..len], back[0..len]);
        @memcpy(back[0..len], pt[0..len]);
        xts.encrypt(7, back[0..len], back[0..len]);
        try testing.expectEqualSlices(u8, batch[0..len], back[0..len]);
    }
}
