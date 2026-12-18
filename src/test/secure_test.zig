const std = @import("std");
const testing = std.testing;

const secure = @import("../secure.zig");
const sm4 = @import("../sm4.zig");
const zuc = @import("../zuc.zig");
const kp = @import("../sm2/keypair.zig");
const key_exchange = @import("../sm2/key_exchange.zig");

const test_key = [_]u8{
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};
const test_iv = [_]u8{
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

fn scalarOne() [32]u8 {
    var scalar: [32]u8 = @splat(0);
    scalar[31] = 1;
    return scalar;
}

test "secure.zero overwrites secret bytes" {
    var data = @as([64]u8, @splat(0xaa));
    secure.zero(&data);
    try testing.expect(std.mem.allEqual(u8, &data, 0));
}

test "SM2 KeyPair.zeroize clears the private key" {
    var pair = try kp.KeyPair.fromPrivateKey(scalarOne());
    try testing.expect(!std.mem.allEqual(u8, &pair.private_key, 0));

    pair.zeroize();
    try testing.expect(std.mem.allEqual(u8, &pair.private_key, 0));

    // The public key is not secret and must remain usable.
    try pair.public_key.rejectIdentity();
}

test "SM2 KeyExchangeContext.deinit clears private and ephemeral keys" {
    const private_key = scalarOne();
    const public_key = try kp.publicKeyFromPrivateKey(private_key);
    var context = try key_exchange.KeyExchangeContext.init(
        testing.io,
        .initiator,
        private_key,
        public_key,
        "secure-test",
    );

    context.deinit();
    try testing.expect(std.mem.allEqual(u8, &context.private_key, 0));
    try testing.expect(std.mem.allEqual(u8, &context.ephemeral_private, 0));
}

test "SM4.zeroize clears the expanded round keys" {
    var ctx = sm4.SM4.init(&test_key);
    ctx.zeroize();
    try testing.expect(std.mem.allEqual(u32, &ctx.rk, 0));
}

test "ZUC.zeroize clears the LFSR and registers" {
    var ctx = zuc.ZUC.init(&test_key, &test_iv);
    ctx.zeroize();
    try testing.expect(std.mem.allEqual(u32, &ctx.lfsr, 0));
    try testing.expectEqual(@as(u32, 0), ctx.r1);
    try testing.expectEqual(@as(u32, 0), ctx.r2);
}

test "ZUC_AEAD.zeroize clears the stored key and IV" {
    var ctx = zuc.ZUC_AEAD.init(&test_key, &test_iv);
    ctx.zeroize();
    try testing.expect(std.mem.allEqual(u8, &ctx.key, 0));
    try testing.expect(std.mem.allEqual(u8, &ctx.iv, 0));
}

// --- Constant-time properties -------------------------------------------
//
// A constant-time comparison must (a) produce the right answer for every
// mismatch position, and (b) not get faster when the mismatch is early. Both
// halves are checked here: the first deterministically, the second with a
// timing probe whose bound is deliberately loose because this runs in debug
// mode on shared CI machines.

fn cteCall(a: *const [32]u8, b: *const [32]u8) bool {
    return secure.constantTimeEqual(a, b);
}

fn isAllZeroCall(a: *const [32]u8, _: *const [32]u8) bool {
    return secure.isAllZero(a);
}

/// Time `iterations` calls of `f(a, b)` and return the elapsed nanoseconds.
fn timeCalls(
    comptime f: fn (*const [32]u8, *const [32]u8) bool,
    a: *const [32]u8,
    b: *const [32]u8,
    iterations: usize,
) i96 {
    var sink: usize = 0;
    const start = std.Io.Clock.now(.awake, testing.io).nanoseconds;
    var i: usize = 0;
    while (i < iterations) : (i += 1) {
        sink +%= @intFromBool(f(a, b));
    }
    const stop = std.Io.Clock.now(.awake, testing.io).nanoseconds;
    std.mem.doNotOptimizeAway(sink);
    return stop - start;
}

/// Require that `lo <= hi * factor` and `hi <= lo * factor` (after ordering
/// the two arguments). Batches that are too short to measure are ignored.
fn expectSameBallpark(x: i96, y: i96, factor: i96) !void {
    const lo = @min(x, y);
    const hi = @max(x, y);
    if (lo <= 1000) return; // timer resolution dominates; nothing to compare
    try testing.expect(hi <= lo * factor);
}

test "Constant-time properties" {
    // Functional half: every mismatch position must be detected, so the loop
    // cannot stop at the first differing byte.
    const base = @as([32]u8, @splat(0x5a));
    try testing.expect(secure.constantTimeEqual(&base, &base));
    for (0..32) |i| {
        var differing = base;
        differing[i] ^= 0x01;
        try testing.expect(!secure.constantTimeEqual(&base, &differing));
    }
    // Lengths are public: a length mismatch is rejected without comparing.
    try testing.expect(!secure.constantTimeEqual(base[0..31], &base));

    // isAllZero must scan the whole slice, not only the first non-zero byte.
    var zeros = @as([32]u8, @splat(0));
    try testing.expect(secure.isAllZero(&zeros));
    for ([_]usize{ 0, 15, 31 }) |i| {
        var one = zeros;
        one[i] = 0x01;
        try testing.expect(!secure.isAllZero(&one));
    }

    // Timing half: the best of several batches for a mismatch at byte 0 must
    // be in the same ballpark as a mismatch at byte 31 (and as an exact
    // match). An early-exit comparison such as std.mem.eql fails this.
    const iterations: usize = 100_000;
    const batches: usize = 7;

    var first = base;
    first[0] ^= 0x01;
    var last = base;
    last[31] ^= 0x01;
    var zero_first = zeros;
    zero_first[0] = 0xff;
    var zero_last = zeros;
    zero_last[31] = 0xff;

    var best_equal: i96 = std.math.maxInt(i96);
    var best_first: i96 = std.math.maxInt(i96);
    var best_last: i96 = std.math.maxInt(i96);
    var best_zeros: i96 = std.math.maxInt(i96);
    var best_zero_first: i96 = std.math.maxInt(i96);
    var best_zero_last: i96 = std.math.maxInt(i96);

    var batch: usize = 0;
    while (batch < batches) : (batch += 1) {
        best_equal = @min(best_equal, timeCalls(cteCall, &base, &base, iterations));
        best_first = @min(best_first, timeCalls(cteCall, &base, &first, iterations));
        best_last = @min(best_last, timeCalls(cteCall, &base, &last, iterations));
        best_zeros = @min(best_zeros, timeCalls(isAllZeroCall, &zeros, &zeros, iterations));
        best_zero_first = @min(best_zero_first, timeCalls(isAllZeroCall, &zero_first, &zeros, iterations));
        best_zero_last = @min(best_zero_last, timeCalls(isAllZeroCall, &zero_last, &zeros, iterations));
    }

    try expectSameBallpark(best_equal, best_first, 5);
    try expectSameBallpark(best_first, best_last, 5);
    try expectSameBallpark(best_zeros, best_zero_first, 5);
    try expectSameBallpark(best_zero_first, best_zero_last, 5);
}
