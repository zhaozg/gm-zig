//! BN254 field/curve primitives for SM9, using Zig's native wide integers.
//! Reference: gmalg SM9 (1-2-4-12 tower, R-ate pairing).

const std = @import("std");

/// The BN254 base field `Fp`: a 256-bit integer reduced modulo `P`.
pub const Fp = u256;
/// Quadratic extension `Fp2 = Fp[u]/(u^2 + 2)`, stored as `c1*u + c0`.
pub const Fp2 = struct { c1: Fp, c0: Fp }; // c1*u + c0, u^2 = -2
/// Degree-4 extension `Fp4 = Fp2[v]/(v^2 - u)`, stored as `c1*v + c0`.
pub const Fp4 = struct { c1: Fp2, c0: Fp2 }; // c1*v + c0, v^2 = u
/// Degree-12 extension `Fp12 = Fp4[w]/(w^3 - v)`, stored as `c2*w^2 + c1*w + c0`.
pub const Fp12 = struct { c2: Fp4, c1: Fp4, c0: Fp4 }; // c2*w^2+c1*w+c0, w^3=v

/// Field modulus `p` of the BN254 curve used by SM9.
pub const P: Fp = 0xB640000002A3A6F1D603AB4FF58EC74521F2934B1A7AEEDBE56F9B27E351457D;
/// Subgroup order `n` (the order of `G1` and `G2`).
pub const N: Fp = 0xB640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25;
/// BN parameter `t` (Frobenius trace minus one).
pub const T: u64 = 0x600000000058F98A;

/// An affine point of `G1` over `Fp`; `(0, 0)` represents the point at infinity.
pub const G1 = struct { x: Fp, y: Fp };
/// An affine point of the sextic twist `G2` over `Fp2`; `(0, 0)` is infinity.
pub const G2 = struct { x: Fp2, y: Fp2 };

/// Generator `P1` of `G1`.
pub const P1 = G1{
    .x = 0x93DE051D62BF718FF5ED0704487D01D6E1E4086909DC3280E8C4E4817C66DDDD,
    .y = 0x21FE8DDA4F21E607631065125C395BBC1C1C00CBFA6024350C464CD70A3EA616,
};
/// Generator `P2` of `G2`.
pub const P2 = G2{
    .x = .{
        .c1 = 0x85AEF3D078640C98597B6027B441A01FF1DD2C190F5E93C454806C11D8806141,
        .c0 = 0x3722755292130B08D2AAB97FD34EC120EE265948D19C17ABF9B7213BAF82D65B,
    },
    .y = .{
        .c1 = 0x17509B092E845C1266BA0D262CBEE6ED0736A96FA347C8BD856DC76B84EBEB96,
        .c0 = 0xA7CF28D519BE3DA65F3170153D278FF247EFBA98A71A08116215BBA5C999A7C7,
    },
};
/// `b'` coefficient of the twist `y^2 = x^3 + b'` defining `G2`.
pub const B_TWIST = Fp2{ .c1 = 5, .c0 = 0 };

/// `a + b mod p`.
pub fn add(a: Fp, b: Fp) Fp {
    const s = a +% b;
    return if (s < a or s >= P) s -% P else s;
}
/// `a - b mod p`.
pub fn sub(a: Fp, b: Fp) Fp {
    const d = a -% b;
    return if (a < b) d +% P else d;
}
const P_LIMBS = [4]u64{
    0xe56f9b27e351457d,
    0x21f2934b1a7aeedb,
    0xd603ab4ff58ec745,
    0xb640000002a3a6f1,
};
const MONT_N0: u64 = 0x892bc42c2f2ee42b; // -P^-1 mod 2^64
const MONT_R2 = [4]u64{
    0x27dea312b417e2d2,
    0x88f8105fae1a5d3f,
    0xe479b522d6706e7b,
    0x2ea795a656f62fbd,
};

fn toLimbs(a: Fp) [4]u64 {
    return .{
        @truncate(a),
        @truncate(a >> 64),
        @truncate(a >> 128),
        @truncate(a >> 192),
    };
}

fn fromLimbs(l: [4]u64) Fp {
    return @as(Fp, l[0]) |
        (@as(Fp, l[1]) << 64) |
        (@as(Fp, l[2]) << 128) |
        (@as(Fp, l[3]) << 192);
}

/// Montgomery multiplication: `a * b * R^-1 mod p` with `R = 2^256`.
///
/// CIOS form with the 4 limbs unrolled: the product and the reduction share
/// one 6-limb accumulator, so there is no temporary 9-limb array and no
/// variable-length carry propagation. The final conditional subtraction is
/// branchless, so the cost does not depend on the operands.
fn montMul(a: Fp, b: Fp) Fp {
    const x = toLimbs(a);
    const y = toLimbs(b);
    var t: [6]u64 = @splat(0);

    inline for (0..4) |i| {
        // t += x[i] * y
        var c: u128 = 0;
        inline for (0..4) |j| {
            const s = @as(u128, x[i]) * y[j] + t[j] + c;
            t[j] = @truncate(s);
            c = s >> 64;
        }
        const top = @as(u128, t[4]) + c;
        t[4] = @truncate(top);
        t[5] = @truncate(top >> 64);

        // t = (t + m * p) / 2^64 with m = t[0] * -p^-1 mod 2^64, which zeroes
        // the lowest limb.
        const m = t[0] *% MONT_N0;
        c = (@as(u128, t[0]) + @as(u128, m) * P_LIMBS[0]) >> 64;
        inline for (1..4) |j| {
            const s = @as(u128, m) * P_LIMBS[j] + t[j] + c;
            t[j - 1] = @truncate(s);
            c = s >> 64;
        }
        const top2 = @as(u128, t[4]) + c;
        t[3] = @truncate(top2);
        t[4] = t[5] +% @as(u64, @truncate(top2 >> 64));
        t[5] = 0;
    }

    // The result is below 2p: subtract p when it fits, in constant time.
    var r = [5]u64{ t[0], t[1], t[2], t[3], t[4] };
    var d: [5]u64 = undefined;
    var borrow: u64 = 0;
    inline for (0..5) |j| {
        const pj: u64 = if (j < 4) P_LIMBS[j] else 0;
        const diff = @as(u128, r[j]) -% pj -% borrow;
        d[j] = @truncate(diff);
        borrow = @as(u64, @truncate(diff >> 64)) & 1;
    }
    const mask: u64 = 0 -% borrow; // borrow == 1 means r < p: keep r
    inline for (0..5) |j| r[j] = (r[j] & mask) | (d[j] & ~mask);
    return fromLimbs(r[0..4].*);
}

/// `a * b mod p`.
pub fn mul(a: Fp, b: Fp) Fp {
    // a*b*R^-1 then *R^2*R^-1 = a*b.
    return montMul(montMul(a, b), fromLimbs(MONT_R2));
}
/// `2a mod p` — an addition, not a multiplication.
inline fn dbl(a: Fp) Fp {
    return add(a, a);
}
/// `3a mod p`.
inline fn trip(a: Fp) Fp {
    return add(add(a, a), a);
}
/// `4a mod p`.
inline fn quad(a: Fp) Fp {
    return dbl(dbl(a));
}
/// `8a mod p`.
inline fn oct(a: Fp) Fp {
    return dbl(quad(a));
}
/// `-a mod p` (`0` maps to `0`).
pub fn neg(a: Fp) Fp {
    return if (a == 0) 0 else P - a;
}
/// Exponentiation that inspects every one of the 256 exponent bits
/// independently of its value: the same multiplications happen for any `e`.
pub fn pow(a: Fp, e: Fp) Fp {
    var r: Fp = 1;
    const base = a;
    var i: usize = 256;
    while (i > 0) {
        i -= 1;
        r = mul(r, r);
        const bit: u1 = @truncate(e >> @intCast(i));
        r = selectFp(bit, mul(r, base), r);
    }
    return r;
}

/// Branchless `bit == 1 ? a : b`.
fn selectFp(bit: u1, a: Fp, b: Fp) Fp {
    const mask: Fp = 0 -% @as(Fp, bit);
    return (a & mask) | (b & ~mask);
}
/// Multiplicative inverse `a^-1 mod p` (`0` maps to `0`).
pub fn inv(a: Fp) Fp {
    if (a == 0) return 0;
    // Binary extended Euclidean inverse for an odd modulus.
    var u: Fp = a;
    var v: Fp = P;
    var x1: Fp = 1;
    var x2: Fp = 0;

    while (u != 1 and v != 1) {
        while ((u & 1) == 0) {
            u >>= 1;
            if ((x1 & 1) == 0) {
                x1 >>= 1;
            } else {
                x1 = (x1 >> 1) + (P >> 1) + 1;
            }
        }
        while ((v & 1) == 0) {
            v >>= 1;
            if ((x2 & 1) == 0) {
                x2 >>= 1;
            } else {
                x2 = (x2 >> 1) + (P >> 1) + 1;
            }
        }
        if (u >= v) {
            u -= v;
            x1 = sub(x1, x2);
        } else {
            v -= u;
            x2 = sub(x2, x1);
        }
    }
    return if (u == 1) x1 else x2;
}

/// The zero element of `Fp2`.
pub fn f2Zero() Fp2 {
    return .{ .c1 = 0, .c0 = 0 };
}
/// The one element of `Fp2`.
pub fn f2One() Fp2 {
    return .{ .c1 = 0, .c0 = 1 };
}
/// `a + b` in `Fp2`.
pub fn f2Add(a: Fp2, b: Fp2) Fp2 {
    return .{ .c1 = add(a.c1, b.c1), .c0 = add(a.c0, b.c0) };
}
/// `a - b` in `Fp2`.
pub fn f2Sub(a: Fp2, b: Fp2) Fp2 {
    return .{ .c1 = sub(a.c1, b.c1), .c0 = sub(a.c0, b.c0) };
}
/// `a * u` in `Fp2` (`u^2 = -2`): a swap plus one doubling, no field
/// multiplication.
pub inline fn f2MulU(a: Fp2) Fp2 {
    return .{ .c1 = a.c0, .c0 = neg(dbl(a.c1)) };
}
/// `2a` in `Fp2`.
pub inline fn f2Dbl(a: Fp2) Fp2 {
    return .{ .c1 = dbl(a.c1), .c0 = dbl(a.c0) };
}
/// `3a` in `Fp2`.
pub inline fn f2Trip(a: Fp2) Fp2 {
    return .{ .c1 = trip(a.c1), .c0 = trip(a.c0) };
}
/// `-a` in `Fp2`.
pub fn f2Neg(a: Fp2) Fp2 {
    return .{ .c1 = neg(a.c1), .c0 = neg(a.c0) };
}
/// `a * b` in `Fp2` (Karatsuba, using `u^2 = -2`).
pub fn f2Mul(a: Fp2, b: Fp2) Fp2 {
    const t0 = mul(a.c1, b.c1);
    const t1 = mul(a.c0, b.c0);
    return .{
        .c1 = sub(sub(mul(add(a.c1, a.c0), add(b.c1, b.c0)), t0), t1),
        .c0 = sub(t1, dbl(t0)),
    };
}
/// Multiplicative inverse in `Fp2` (`0` maps to `0`).
pub fn f2Inv(a: Fp2) Fp2 {
    const den = sub(neg(dbl(mul(a.c1, a.c1))), mul(a.c0, a.c0));
    const d = inv(den);
    return .{ .c1 = mul(a.c1, d), .c0 = neg(mul(a.c0, d)) };
}
/// True when both coefficients of `a` are zero.
pub fn f2IsZero(a: Fp2) bool {
    return a.c1 == 0 and a.c0 == 0;
}
/// True when `a` and `b` are the same `Fp2` element.
pub fn f2Eq(a: Fp2, b: Fp2) bool {
    return a.c1 == b.c1 and a.c0 == b.c0;
}

/// Square root in `Fp2` (`null` when `a` is not a quadratic residue).
pub fn f2Sqrt(a: Fp2) ?Fp2 {
    const t = sub(mul(a.c0, a.c0), dbl(mul(a.c1, a.c1)));
    const w = fpSqrt(t) orelse return null;
    var w2 = neg(w);
    if (w2 == 0) w2 = w;
    const inv2 = inv(2);
    for ([_]Fp{ w, w2 }) |candidate| {
        const v = mul(add(a.c0, candidate), inv2);
        if (fpSqrt(v)) |y| {
            const denom = dbl(y);
            if (denom == 0) return null;
            return .{ .c1 = mul(a.c1, inv(denom)), .c0 = y };
        }
    }
    return null;
}

/// Square root in `Fp` (`null` when `a` is not a quadratic residue).
pub fn fpSqrt(a: Fp) ?Fp {
    if (a == 0) return 0;
    const q = P;
    const exp = (q + 3) / 8;
    var y = pow(a, exp);
    if (mul(y, y) == a) return y;
    const sqrt_m1 = pow(2, (q - 1) / 4);
    y = mul(y, sqrt_m1);
    if (mul(y, y) == a) return y;
    return null;
}

/// Add two `G2` points in affine coordinates (`(0, 0)` is infinity).
pub fn g2Add(p: G2, q: G2) G2 {
    // Infinity is (0, 0).
    if (p.x.c1 == 0 and p.x.c0 == 0 and p.y.c1 == 0 and p.y.c0 == 0) return q;
    if (q.x.c1 == 0 and q.x.c0 == 0 and q.y.c1 == 0 and q.y.c0 == 0) return p;

    if (f2Eq(p.x, q.x)) {
        if (!f2Eq(p.y, q.y)) return .{ .x = f2Zero(), .y = f2Zero() };
        const num = f2Mul(f2Trip(p.x), p.x);
        const lam = f2Mul(num, f2Inv(f2Dbl(p.y)));
        const x3 = f2Sub(f2Mul(lam, lam), f2Dbl(p.x));
        return .{ .x = x3, .y = f2Sub(f2Mul(lam, f2Sub(p.x, x3)), p.y) };
    }
    const lam = f2Mul(f2Sub(q.y, p.y), f2Inv(f2Sub(q.x, p.x)));
    const x3 = f2Sub(f2Sub(f2Mul(lam, lam), p.x), q.x);
    return .{ .x = x3, .y = f2Sub(f2Mul(lam, f2Sub(p.x, x3)), p.y) };
}

fn selectFp2(bit: u1, a: Fp2, b: Fp2) Fp2 {
    return .{ .c1 = selectFp(bit, a.c1, b.c1), .c0 = selectFp(bit, a.c0, b.c0) };
}

fn selectG2Jac(bit: u1, a: G2Jac, b: G2Jac) G2Jac {
    return .{
        .x = selectFp2(bit, a.x, b.x),
        .y = selectFp2(bit, a.y, b.y),
        .z = selectFp2(bit, a.z, b.z),
    };
}

/// See `g1Mul`: the control flow does not depend on `k`.
pub fn g2Mul(k: Fp, p: G2) G2 {
    if (f2Eq(p.x, P2.x) and f2Eq(p.y, P2.y)) return g2MulFixed(k);

    var r = G2Jac{ .x = f2Zero(), .y = f2Zero(), .z = f2Zero() };
    var i: usize = 256;
    while (i > 0) {
        i -= 1;
        r = g2JacDouble(r);
        const sum = g2JacAddAffine(r, p);
        const bit: u1 = @truncate(k >> @intCast(i));
        r = selectG2Jac(bit, sum, r);
    }
    return g2JacToAffine(r);
}

/// Add two `G1` points in affine coordinates (`(0, 0)` is infinity).
pub fn g1Add(p: G1, q: G1) G1 {
    if (p.x == 0 and p.y == 0) return q;
    if (q.x == 0 and q.y == 0) return p;
    if (p.x == q.x) {
        if (p.y != q.y) return .{ .x = 0, .y = 0 };
        const lam = mul(trip(mul(p.x, p.x)), inv(dbl(p.y)));
        const x3 = sub(mul(lam, lam), dbl(p.x));
        return .{ .x = x3, .y = sub(mul(lam, sub(p.x, x3)), p.y) };
    }
    const lam = mul(sub(q.y, p.y), inv(sub(q.x, p.x)));
    const x3 = sub(sub(mul(lam, lam), p.x), q.x);
    return .{ .x = x3, .y = sub(mul(lam, sub(p.x, x3)), p.y) };
}

const G1Jac = struct { x: Fp, y: Fp, z: Fp };
const G2Jac = struct { x: Fp2, y: Fp2, z: Fp2 };

fn g1JacDouble(p: G1Jac) G1Jac {
    if (p.z == 0 or p.y == 0) return .{ .x = 0, .y = 0, .z = 0 };
    const a = mul(p.x, p.x);
    const b = mul(p.y, p.y);
    const c = mul(b, b);
    const xb = add(p.x, b);
    const d = dbl(sub(sub(mul(xb, xb), a), c));
    const e = trip(a);
    const f = mul(e, e);
    const x3 = sub(f, dbl(d));
    const y3 = sub(mul(e, sub(d, x3)), oct(c));
    const z3 = dbl(mul(p.y, p.z));
    return .{ .x = x3, .y = y3, .z = z3 };
}

fn g1JacAddAffine(p: G1Jac, q: G1) G1Jac {
    if (p.z == 0) return .{ .x = q.x, .y = q.y, .z = 1 };
    const z1z1 = mul(p.z, p.z);
    const uu2 = mul(q.x, z1z1);
    const s2 = mul(q.y, mul(p.z, z1z1));
    const h = sub(uu2, p.x);
    const hh = mul(h, h);
    if (hh == 0) {
        if (s2 == p.y) return g1JacDouble(p);
        return .{ .x = 0, .y = 0, .z = 0 };
    }
    const i = quad(hh);
    const j = mul(h, i);
    const r = dbl(sub(s2, p.y));
    const v = mul(p.x, i);
    const x3 = sub(sub(mul(r, r), j), dbl(v));
    const y3 = sub(mul(r, sub(v, x3)), dbl(mul(p.y, j)));
    const z3 = sub(sub(mul(add(p.z, h), add(p.z, h)), z1z1), hh);
    return .{ .x = x3, .y = y3, .z = z3 };
}

fn g1JacToAffine(p: G1Jac) G1 {
    if (p.z == 0) return .{ .x = 0, .y = 0 };
    const zinv = inv(p.z);
    const zinv2 = mul(zinv, zinv);
    return .{ .x = mul(p.x, zinv2), .y = mul(p.y, mul(zinv2, zinv)) };
}

fn selectG1Jac(bit: u1, a: G1Jac, b: G1Jac) G1Jac {
    return .{
        .x = selectFp(bit, a.x, b.x),
        .y = selectFp(bit, a.y, b.y),
        .z = selectFp(bit, a.z, b.z),
    };
}

/// Scalar multiplication whose control flow does not depend on `k`: every one
/// of the 256 bits performs the same sequence of point operations, and the
/// addition result is picked with a mask instead of a branch. Used with
/// private keys and nonces, so it must not leak bit values through timing.
pub fn g1Mul(k: Fp, p: G1) G1 {
    // The combination table only exists for the generator; the test is on a
    // public point, so the branch leaks nothing about `k`.
    if (p.x == P1.x and p.y == P1.y) return g1MulFixed(k);

    var r = G1Jac{ .x = 0, .y = 0, .z = 0 };
    var i: usize = 256;
    while (i > 0) {
        i -= 1;
        r = g1JacDouble(r);
        const sum = g1JacAddAffine(r, p);
        const bit: u1 = @truncate(k >> @intCast(i));
        r = selectG1Jac(bit, sum, r);
    }
    return g1JacToAffine(r);
}

/// `4a` in `Fp2`.
pub inline fn f2Quad(a: Fp2) Fp2 {
    return f2Dbl(f2Dbl(a));
}
/// `8a` in `Fp2`.
pub inline fn f2Eight(a: Fp2) Fp2 {
    return f2Dbl(f2Dbl(f2Dbl(a)));
}
/// `a * s` for an `Fp2` element and a base-field scalar.
pub fn f2Scale(a: Fp2, s: Fp) Fp2 {
    return .{ .c1 = mul(a.c1, s), .c0 = mul(a.c0, s) };
}
/// `1/(-2) mod p`, the constant used to divide an `Fp2` element by `u`
/// (`u^-1 = u/(-2)`).
pub const inv_neg2: Fp = (P - 1) / 2;
/// `a / u` in `Fp2`: `a * u^-1`, one multiplication by a constant.
pub inline fn f2DivU(a: Fp2) Fp2 {
    return .{ .c1 = mul(a.c0, inv_neg2), .c0 = a.c1 };
}

fn g2JacDouble(p: G2Jac) G2Jac {
    if (f2IsZero(p.z) or f2IsZero(p.y)) return .{ .x = f2Zero(), .y = f2Zero(), .z = f2Zero() };
    const a = f2Mul(p.x, p.x);
    const b = f2Mul(p.y, p.y);
    const c = f2Mul(b, b);
    const d = f2Dbl(f2Sub(f2Sub(f2Mul(f2Add(p.x, b), f2Add(p.x, b)), a), c));
    const e = f2Trip(a);
    const f = f2Mul(e, e);
    const x3 = f2Sub(f, f2Dbl(d));
    const y3 = f2Sub(f2Mul(e, f2Sub(d, x3)), f2Eight(c));
    const z3 = f2Mul(f2Dbl(p.y), p.z);
    return .{ .x = x3, .y = y3, .z = z3 };
}

fn g2JacAddAffine(p: G2Jac, q: G2) G2Jac {
    if (f2IsZero(p.z)) return .{ .x = q.x, .y = q.y, .z = f2One() };
    const z1z1 = f2Mul(p.z, p.z);
    const uu2 = f2Mul(q.x, z1z1);
    const s2 = f2Mul(q.y, f2Mul(p.z, z1z1));
    const h = f2Sub(uu2, p.x);
    const hh = f2Mul(h, h);
    if (f2IsZero(hh)) {
        if (f2Eq(s2, p.y)) return g2JacDouble(p);
        return .{ .x = f2Zero(), .y = f2Zero(), .z = f2Zero() };
    }
    const i = f2Dbl(f2Dbl(hh));
    const j = f2Mul(h, i);
    const r = f2Dbl(f2Sub(s2, p.y));
    const v = f2Mul(p.x, i);
    const x3 = f2Sub(f2Sub(f2Mul(r, r), j), f2Dbl(v));
    const y3 = f2Sub(f2Mul(r, f2Sub(v, x3)), f2Dbl(f2Mul(p.y, j)));
    const z3 = f2Sub(f2Sub(f2Mul(f2Add(p.z, h), f2Add(p.z, h)), z1z1), hh);
    return .{ .x = x3, .y = y3, .z = z3 };
}

fn g2JacToAffine(p: G2Jac) G2 {
    if (f2IsZero(p.z)) return .{ .x = f2Zero(), .y = f2Zero() };
    const zinv = f2Inv(p.z);
    const zinv2 = f2Mul(zinv, zinv);
    return .{ .x = f2Mul(p.x, zinv2), .y = f2Mul(p.y, f2Mul(zinv2, zinv)) };
}

/// True when `p` satisfies the twist equation `y^2 = x^3 + B_TWIST`.
pub fn g2OnCurve(p: G2) bool {
    const y2 = f2Mul(p.y, p.y);
    const x3 = f2Mul(f2Mul(p.x, p.x), p.x);
    return f2Eq(y2, f2Add(x3, B_TWIST));
}

test "G2 generator and doubling match reference" {
    try std.testing.expect(g2OnCurve(P2));
    const d = g2Mul(2, P2);
    try std.testing.expectEqual(
        @as(Fp, 0x513F149AB53E94BB3A0367C61FF87670E025DB30C57F84594E4BA4D7B3C656CF),
        d.x.c1,
    );
    try std.testing.expectEqual(
        @as(Fp, 0x2A74F8561B91993205EB512576AD56221EA5963F3DA078240D55594FB051EA86),
        d.x.c0,
    );
    try std.testing.expectEqual(
        @as(Fp, 0x776DE41DB0511B8976D69C982DD4757D641487C68D13CBEE7069396C20CD3459),
        d.y.c1,
    );
    try std.testing.expectEqual(
        @as(Fp, 0x8E3D9EC4E63D5B9F83081FB97B715430C8BFC6F1A1321A89627B9A4E8961C7BD),
        d.y.c0,
    );
}

test "G1 scalar multiplication matches reference" {
    const p2 = g1Mul(2, P1);
    try std.testing.expectEqual(
        @as(Fp, 68837315291996743217041636622852396466818836882647819428664965029664991212722),
        p2.x,
    );
    try std.testing.expectEqual(
        @as(Fp, 41865216905745220189262372230466479811613031676539468004305532680884167287293),
        p2.y,
    );
}

test "scalar multiplication handles edge and split scalars" {
    // k == 0 gives the point at infinity.
    const zero1 = g1Mul(0, P1);
    try std.testing.expectEqual(@as(Fp, 0), zero1.x);
    try std.testing.expectEqual(@as(Fp, 0), zero1.y);

    // k == 1 gives the point itself (the ladder must not drop the top bit).
    const one1 = g1Mul(1, P1);
    try std.testing.expectEqual(P1.x, one1.x);
    try std.testing.expectEqual(P1.y, one1.y);

    // (a + b) * P == a * P + b * P.
    const a: Fp = 0x123456789abcdef;
    const b: Fp = 0xfedcba987654321;
    const ab = a + b;

    const g1_lhs = g1Mul(ab, P1);
    const g1_rhs = g1Add(g1Mul(a, P1), g1Mul(b, P1));
    try std.testing.expectEqual(g1_rhs.x, g1_lhs.x);
    try std.testing.expectEqual(g1_rhs.y, g1_lhs.y);

    const g2_lhs = g2Mul(ab, P2);
    const g2_rhs = g2Add(g2Mul(a, P2), g2Mul(b, P2));
    try std.testing.expect(f2Eq(g2_rhs.x, g2_lhs.x));
    try std.testing.expect(f2Eq(g2_rhs.y, g2_lhs.y));
}

test "pow agrees with inv for a fixed exponent path" {
    const x: Fp = 0x1234567890abcdef1234567890abcdef;
    try std.testing.expectEqual(mul(x, pow(x, P - 2)), 1);
    try std.testing.expectEqual(mul(x, inv(x)), 1);
    try std.testing.expectEqual(pow(x, 0), 1);
    try std.testing.expectEqual(pow(x, 1), x);
}
test "Fp12 arithmetic is internally consistent" {
    const x = Fp12{
        .c2 = .{ .c1 = .{ .c1 = 3, .c0 = 5 }, .c0 = .{ .c1 = 7, .c0 = 11 } },
        .c1 = .{ .c1 = .{ .c1 = 13, .c0 = 17 }, .c0 = .{ .c1 = 19, .c0 = 23 } },
        .c0 = .{ .c1 = .{ .c1 = 29, .c0 = 31 }, .c0 = .{ .c1 = 37, .c0 = 41 } },
    };
    try std.testing.expect(f12Eq(f12Mul(x, f12One()), x));
    try std.testing.expect(f12Eq(f12Mul(x, f12Inv(x)), f12One()));
}

/// The zero element of `Fp4`.
pub fn f4Zero() Fp4 {
    return .{ .c1 = f2Zero(), .c0 = f2Zero() };
}
/// The one element of `Fp4`.
pub fn f4One() Fp4 {
    return .{ .c1 = f2Zero(), .c0 = f2One() };
}
/// `a + b` in `Fp4`.
pub fn f4Add(a: Fp4, b: Fp4) Fp4 {
    return .{ .c1 = f2Add(a.c1, b.c1), .c0 = f2Add(a.c0, b.c0) };
}
/// `a - b` in `Fp4`.
pub fn f4Sub(a: Fp4, b: Fp4) Fp4 {
    return .{ .c1 = f2Sub(a.c1, b.c1), .c0 = f2Sub(a.c0, b.c0) };
}
/// `-a` in `Fp4`.
pub fn f4Neg(a: Fp4) Fp4 {
    return .{ .c1 = f2Neg(a.c1), .c0 = f2Neg(a.c0) };
}
fn f4Alpha() Fp2 {
    return .{ .c1 = 1, .c0 = 0 };
}
/// `a * b` in `Fp4` (Karatsuba, using `v^2 = u`).
pub fn f4Mul(a: Fp4, b: Fp4) Fp4 {
    const t0 = f2Mul(a.c1, b.c1);
    const t1 = f2Mul(a.c0, b.c0);
    return .{
        .c1 = f2Sub(f2Sub(f2Mul(f2Add(a.c1, a.c0), f2Add(b.c1, b.c0)), t0), t1),
        .c0 = f2Add(f2MulU(t0), t1),
    };
}
/// Multiplicative inverse in `Fp4` (`0` maps to `0`).
pub fn f4Inv(a: Fp4) Fp4 {
    const den = f2Sub(f2Mul(f4Alpha(), f2Mul(a.c1, a.c1)), f2Mul(a.c0, a.c0));
    const d = f2Inv(den);
    return .{ .c1 = f2Mul(a.c1, d), .c0 = f2Neg(f2Mul(a.c0, d)) };
}
/// `a * v` in `Fp4` (`v^2 = u`): `(a1 v + a0) v = a1 u + a0 v`, so the
/// coefficients swap with one multiply-by-`u` instead of a full product.
pub inline fn f4ByV(a: Fp4) Fp4 {
    return .{ .c1 = a.c0, .c0 = f2MulU(a.c1) };
}
/// True when `a` and `b` are the same `Fp4` element.
pub fn f4Eq(a: Fp4, b: Fp4) bool {
    return f2Eq(a.c1, b.c1) and f2Eq(a.c0, b.c0);
}
/// True when both `Fp2` coefficients of `a` are zero.
pub fn f4IsZero(a: Fp4) bool {
    return a.c1.c1 == 0 and a.c1.c0 == 0 and a.c0.c1 == 0 and a.c0.c0 == 0;
}

/// The zero element of `Fp12`.
pub fn f12Zero() Fp12 {
    return .{ .c2 = f4Zero(), .c1 = f4Zero(), .c0 = f4Zero() };
}
/// The one element of `Fp12`.
pub fn f12One() Fp12 {
    return .{ .c2 = f4Zero(), .c1 = f4Zero(), .c0 = f4One() };
}
/// Branchless `bit == 1 ? a : b` for Fp12 values.
pub fn f12Select(bit: u1, a: Fp12, b: Fp12) Fp12 {
    const f4Sel = struct {
        fn call(f: u1, x: Fp4, y: Fp4) Fp4 {
            return .{ .c1 = selectFp2(f, x.c1, y.c1), .c0 = selectFp2(f, x.c0, y.c0) };
        }
    };
    return .{
        .c2 = f4Sel.call(bit, a.c2, b.c2),
        .c1 = f4Sel.call(bit, a.c1, b.c1),
        .c0 = f4Sel.call(bit, a.c0, b.c0),
    };
}

/// `a * b` in `Fp12` (Karatsuba over `Fp4`, using `w^3 = v`).
pub fn f12Mul(a: Fp12, b: Fp12) Fp12 {
    const z2 = f4Mul(a.c2, b.c2);
    const z1 = f4Mul(a.c1, b.c1);
    const z0 = f4Mul(a.c0, b.c0);
    const a2a1 = f4Mul(f4Add(a.c2, a.c1), f4Add(b.c2, b.c1));
    const a2a0 = f4Mul(f4Add(a.c2, a.c0), f4Add(b.c2, b.c0));
    const a1a0 = f4Mul(f4Add(a.c1, a.c0), f4Add(b.c1, b.c0));
    const uz2 = f4ByV(z2);
    const cross2 = f4Sub(a2a1, f4Add(z2, z1));
    return .{
        .c2 = f4Sub(f4Add(a2a0, z1), f4Add(z2, z0)),
        .c1 = f4Sub(f4Add(uz2, a1a0), f4Add(z1, z0)),
        .c0 = f4Add(f4ByV(cross2), z0),
    };
}
/// Multiplicative inverse in `Fp12` (`0` maps to `0`).
pub fn f12Inv(a: Fp12) Fp12 {
    const uz2 = f4ByV(a.c2);
    const uz1 = f4ByV(a.c1);
    const t0 = f4Sub(f4Mul(a.c1, a.c1), f4Mul(a.c2, a.c0));
    const t1 = f4Sub(f4Mul(uz2, a.c2), f4Mul(a.c1, a.c0));
    const t2 = f4Sub(f4Mul(a.c0, a.c0), f4Mul(uz2, a.c1));
    const det = f4Add(f4Mul(uz2, t1), f4Add(f4Mul(uz1, t0), f4Mul(a.c0, t2)));
    const d = f4Inv(det);
    return .{ .c2 = f4Mul(t0, d), .c1 = f4Mul(t1, d), .c0 = f4Mul(t2, d) };
}
/// True when `a` and `b` are the same `Fp12` element.
pub fn f12Eq(a: Fp12, b: Fp12) bool {
    return f4Eq(a.c2, b.c2) and f4Eq(a.c1, b.c1) and f4Eq(a.c0, b.c0);
}

/// True when `p` satisfies `y^2 = x^3 + 5`.
pub fn g1OnCurve(p: G1) bool {
    return mul(p.y, p.y) == add(mul(mul(p.x, p.x), p.x), 5);
}

// Fixed-base comb tables for the SM9 generators. A 4-bit comb removes all
// doublings from scalar multiplication: k*P becomes 64 mixed additions.
const G1_TABLE_WINDOWS = 64;
const G2_TABLE_WINDOWS = 64;

var g1_table: [G1_TABLE_WINDOWS][16]G1 = undefined;
var g1_table_ready: std.atomic.Value(bool) = .init(false);
var g1_table_lock: std.atomic.Value(bool) = .init(false);

var g2_table: [G2_TABLE_WINDOWS][16]G2 = undefined;
var g2_table_ready: std.atomic.Value(bool) = .init(false);
var g2_table_lock: std.atomic.Value(bool) = .init(false);

fn batchInvertFp(zs: []Fp) void {
    var prefix: [1024]Fp = undefined;
    var prod: Fp = 1;
    for (zs, 0..) |z, i| {
        prefix[i] = prod;
        if (z != 0) prod = mul(prod, z);
    }
    var inv_prod = inv(prod);
    var i = zs.len;
    while (i > 0) {
        i -= 1;
        const z = zs[i];
        if (z == 0) continue;
        const zinv = mul(inv_prod, prefix[i]);
        inv_prod = mul(inv_prod, z);
        zs[i] = zinv;
    }
}

fn batchInvertFp2(zs: []Fp2) void {
    var prefix: [1024]Fp2 = undefined;
    var prod = f2One();
    for (zs, 0..) |z, i| {
        prefix[i] = prod;
        if (!f2IsZero(z)) prod = f2Mul(prod, z);
    }
    var inv_prod = f2Inv(prod);
    var i = zs.len;
    while (i > 0) {
        i -= 1;
        const z = zs[i];
        if (f2IsZero(z)) continue;
        const zinv = f2Mul(inv_prod, prefix[i]);
        inv_prod = f2Mul(inv_prod, z);
        zs[i] = zinv;
    }
}

fn buildG1Table() void {
    var jac: [G1_TABLE_WINDOWS][16]G1Jac = undefined;
    var base_jac = G1Jac{ .x = P1.x, .y = P1.y, .z = 1 };
    for (0..G1_TABLE_WINDOWS) |w| {
        const base = g1JacToAffine(base_jac);
        jac[w][0] = .{ .x = 0, .y = 0, .z = 0 };
        jac[w][1] = base_jac;
        var d: usize = 2;
        while (d < 16) : (d += 1) {
            jac[w][d] = g1JacAddAffine(jac[w][d - 1], base);
        }
        var k: usize = 0;
        while (k < 4) : (k += 1) base_jac = g1JacDouble(base_jac);
    }
    var zs: [1024]Fp = undefined;
    for (0..64) |w| {
        for (0..16) |d| zs[w * 16 + d] = jac[w][d].z;
    }
    batchInvertFp(&zs);
    for (0..64) |w| {
        for (0..16) |d| {
            const idx = w * 16 + d;
            if (zs[idx] == 0) {
                g1_table[w][d] = .{ .x = 0, .y = 0 };
            } else {
                const zinv2 = mul(zs[idx], zs[idx]);
                g1_table[w][d] = .{
                    .x = mul(jac[w][d].x, zinv2),
                    .y = mul(jac[w][d].y, mul(zinv2, zs[idx])),
                };
            }
        }
    }
}

/// Build the comb table once per process.
///
/// `std.Io.Mutex` needs an `Io` instance the arithmetic helpers do not have, so
/// the one-time init uses a spin lock: the critical section runs once and the
/// fast path is a single acquire load.
fn ensureG1Table() void {
    if (g1_table_ready.load(.acquire)) return;
    while (g1_table_lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    defer g1_table_lock.store(false, .release);
    if (g1_table_ready.load(.monotonic)) return;
    buildG1Table();
    g1_table_ready.store(true, .release);
}

/// `k * P1` from the comb table: 64 mixed additions and no doublings.
///
/// The digit of each window is looked up by scanning the whole window with
/// `selectFp`, and the addition result is picked with a mask when the digit is
/// zero, so neither the table access nor the addition count depends on `k`.
fn g1MulFixed(k: Fp) G1 {
    ensureG1Table();
    var r = G1Jac{ .x = 0, .y = 0, .z = 0 };
    var w: usize = 0;
    while (w < G1_TABLE_WINDOWS) : (w += 1) {
        const d: usize = @intCast((k >> @intCast(w * 4)) & 0xf);
        var q = G1{ .x = 0, .y = 0 };
        var i: usize = 1;
        while (i < 16) : (i += 1) {
            const m: u1 = @intFromBool(i == d);
            q.x = selectFp(m, g1_table[w][i].x, q.x);
            q.y = selectFp(m, g1_table[w][i].y, q.y);
        }
        r = selectG1Jac(@intFromBool(d != 0), g1JacAddAffine(r, q), r);
    }
    return g1JacToAffine(r);
}

fn buildG2Table() void {
    var jac: [G2_TABLE_WINDOWS][16]G2Jac = undefined;
    var base_jac = G2Jac{ .x = P2.x, .y = P2.y, .z = f2One() };
    for (0..G2_TABLE_WINDOWS) |w| {
        const base = g2JacToAffine(base_jac);
        jac[w][0] = .{ .x = f2Zero(), .y = f2Zero(), .z = f2Zero() };
        jac[w][1] = base_jac;
        var d: usize = 2;
        while (d < 16) : (d += 1) {
            jac[w][d] = g2JacAddAffine(jac[w][d - 1], base);
        }
        var kk: usize = 0;
        while (kk < 4) : (kk += 1) base_jac = g2JacDouble(base_jac);
    }
    var zs: [1024]Fp2 = undefined;
    for (0..64) |w| {
        for (0..16) |d| zs[w * 16 + d] = jac[w][d].z;
    }
    batchInvertFp2(&zs);
    for (0..64) |w| {
        for (0..16) |d| {
            const idx = w * 16 + d;
            if (f2IsZero(zs[idx])) {
                g2_table[w][d] = .{ .x = f2Zero(), .y = f2Zero() };
            } else {
                const zinv2 = f2Mul(zs[idx], zs[idx]);
                g2_table[w][d] = .{
                    .x = f2Mul(jac[w][d].x, zinv2),
                    .y = f2Mul(jac[w][d].y, f2Mul(zinv2, zs[idx])),
                };
            }
        }
    }
}

/// Build the comb table once per process (see `ensureG1Table`).
fn ensureG2Table() void {
    if (g2_table_ready.load(.acquire)) return;
    while (g2_table_lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    defer g2_table_lock.store(false, .release);
    if (g2_table_ready.load(.monotonic)) return;
    buildG2Table();
    g2_table_ready.store(true, .release);
}

/// `k * P2` from the comb table (see `g1MulFixed`).
fn g2MulFixed(k: Fp) G2 {
    ensureG2Table();
    var r = G2Jac{ .x = f2Zero(), .y = f2Zero(), .z = f2Zero() };
    var w: usize = 0;
    while (w < G2_TABLE_WINDOWS) : (w += 1) {
        const d: usize = @intCast((k >> @intCast(w * 4)) & 0xf);
        var q = G2{ .x = f2Zero(), .y = f2Zero() };
        var i: usize = 1;
        while (i < 16) : (i += 1) {
            const m: u1 = @intFromBool(i == d);
            q.x = selectFp2(m, g2_table[w][i].x, q.x);
            q.y = selectFp2(m, g2_table[w][i].y, q.y);
        }
        r = selectG2Jac(@intFromBool(d != 0), g2JacAddAffine(r, q), r);
    }
    return g2JacToAffine(r);
}
