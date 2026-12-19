//! Differential tests for the hand-written Montgomery operations.
//!
//! `src/sm2/montgomery.zig` replaces the fiat-generated `mul`, `square`, `add`,
//! `sub` and `opp` of both SM2 fields with versions written for the modulus: a
//! multiplication whose 512-bit product is a symmetric 10-multiply squaring
//! when squaring, and a reduction that cancels one limb per round; `add` folds
//! the conditional subtraction into one add of `2^256 - modulus`, and `sub`
//! adds the modulus back on a borrow. They are checked here against the fiat
//! code they replace (`sm2_64.zig` for the base field,
//! `sm2_scalar_64.zig` for the scalar field), on the boundary values and on
//! random operands — and every result has to be canonical (`< modulus`),
//! which both implementations promise.

const std = @import("std");
const testing = std.testing;

const fp = @import("../sm2/fp.zig").impl;
const fn_impl = @import("../sm2/fn.zig").impl;
const fiat_fp = @import("../sm2/sm2_64.zig");
const fiat_fn = @import("../sm2/sm2_scalar_64.zig");

/// The SM2 base field order.
const p: u256 = 0xfffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff;
/// The SM2 group order (the scalar field modulus).
const n: u256 = 0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123;

fn limbs(x: u256) [4]u64 {
    return .{
        @truncate(x),
        @truncate(x >> 64),
        @truncate(x >> 128),
        @truncate(x >> 192),
    };
}

fn value(l: [4]u64) u256 {
    return @as(u256, l[0]) | (@as(u256, l[1]) << 64) | (@as(u256, l[2]) << 128) | (@as(u256, l[3]) << 192);
}

/// Boundary values for a modulus: zero, small numbers, powers of two and the
/// top of the field (`m - 1`, `m - 2`, ...), where the carry and borrow paths
/// of every operation are the interesting ones.
fn edgeValues(comptime m: u256) [14]u256 {
    return .{
        0,
        1,
        2,
        3,
        0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, // 2^255 - 1
        1 << 255,
        (1 << 255) + 1,
        m - 1,
        m - 2,
        m - 3,
        m / 2,
        0xffffffffffffffff,
        0x0000000100000000000000000000000000000000000000000000000000000000,
        m - 0xffffffffffffffff,
    };
}

/// Check `mul`, `square`, `add`, `sub` and `opp` of one field against its
/// fiat module, for the operand pair `(a, b)`: same bits out, and the result
/// canonical.
fn checkAll(
    comptime impl: type,
    comptime fiat: type,
    comptime m: u256,
    a: [4]u64,
    b: [4]u64,
) !void {
    var out: [4]u64 = undefined;
    var expected: [4]u64 = undefined;

    impl.square(&out, a);
    fiat.square(&expected, a);
    try testing.expectEqualSlices(u64, &expected, &out);
    try testing.expect(value(out) < m);

    impl.mul(&out, a, b);
    fiat.mul(&expected, a, b);
    try testing.expectEqualSlices(u64, &expected, &out);
    try testing.expect(value(out) < m);

    impl.add(&out, a, b);
    fiat.add(&expected, a, b);
    try testing.expectEqualSlices(u64, &expected, &out);
    try testing.expect(value(out) < m);

    impl.sub(&out, a, b);
    fiat.sub(&expected, a, b);
    try testing.expectEqualSlices(u64, &expected, &out);
    try testing.expect(value(out) < m);

    impl.opp(&out, a);
    fiat.opp(&expected, a);
    try testing.expectEqualSlices(u64, &expected, &out);
    try testing.expect(value(out) < m);
}

test "Fp mul/square/add/sub/opp match fiat on the boundary values" {
    for (edgeValues(p)) |x| {
        try testing.expect(x < p);
        for (edgeValues(p)) |y| {
            try checkAll(fp, fiat_fp, p, limbs(x), limbs(y));
        }
    }
}

test "Fn mul/square/add/sub/opp match fiat on the boundary values" {
    // The same implementation over a modulus whose low limb is not -1, so the
    // Montgomery multiplier is a real multiply there.
    for (edgeValues(n)) |x| {
        try testing.expect(x < n);
        for (edgeValues(n)) |y| {
            try checkAll(fn_impl, fiat_fn, n, limbs(x), limbs(y));
        }
    }
}

test "Fp mul/square/add/sub/opp match fiat on random operands" {
    var prng = std.Random.DefaultPrng.init(0x5eed_f1e1d);
    const rand = prng.random();

    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        var a: [4]u64 = undefined;
        var b: [4]u64 = undefined;
        rand.bytes(std.mem.asBytes(&a));
        rand.bytes(std.mem.asBytes(&b));
        if (value(a) >= p or value(b) >= p) continue;
        try checkAll(fp, fiat_fp, p, a, b);
    }
}

test "Fn mul/square/add/sub/opp match fiat on random operands" {
    var prng = std.Random.DefaultPrng.init(0x5eed_f1e2d);
    const rand = prng.random();

    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        var a: [4]u64 = undefined;
        var b: [4]u64 = undefined;
        rand.bytes(std.mem.asBytes(&a));
        rand.bytes(std.mem.asBytes(&b));
        if (value(a) >= n or value(b) >= n) continue;
        try checkAll(fn_impl, fiat_fn, n, a, b);
    }
}

test "Fp operands just below the modulus" {
    // Values clustered just below `p`: a + b then has to carry out of four
    // limbs, which is the case the `cval` fold of `add` exists for.
    var prng = std.Random.DefaultPrng.init(0xfa11_ed);
    const rand = prng.random();

    var i: usize = 0;
    while (i < 500) : (i += 1) {
        const d = rand.int(u32);
        const a = limbs(p - 1 - d);
        const b = limbs(p - 1 - (d >> 3));
        var out: [4]u64 = undefined;
        var expected: [4]u64 = undefined;
        fp.add(&out, a, b);
        fiat_fp.add(&expected, a, b);
        try testing.expectEqualSlices(u64, &expected, &out);
        try testing.expect(value(out) < p);
    }
}
