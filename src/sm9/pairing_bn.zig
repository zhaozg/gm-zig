//! SM9 R-ate pairing on the standard BN254 parameters.
//! The field/curve primitives live in `bn.zig`.

const std = @import("std");
const bn = @import("bn.zig");

const Fp = bn.Fp;
const Fp2 = bn.Fp2;
const Fp4 = bn.Fp4;
const Fp12 = bn.Fp12;
const G1 = bn.G1;
const G2 = bn.G2;

/// Errors returned by the pairing helpers.
pub const PairingError = error{PairingFailed};

/// Embed an `Fp` element into `Fp12` (in the `c0.c0.c0` slot).
pub fn f12FromFp(a: Fp) Fp12 {
    return .{
        .c2 = bn.f4Zero(),
        .c1 = bn.f4Zero(),
        .c0 = .{ .c1 = bn.f2Zero(), .c0 = .{ .c1 = 0, .c0 = a } },
    };
}

/// Raise `a` to a small exponent `e` by square-and-multiply.
pub fn f12PowSmall(a: Fp12, e: u64) Fp12 {
    var r = bn.f12One();
    var base = a;
    var exp = e;
    while (exp != 0) : (exp >>= 1) {
        if (exp & 1 != 0) r = bn.f12Mul(r, base);
        base = bn.f12Mul(base, base);
    }
    return r;
}

/// Exponentiation by a 256-bit exponent in 4-bit windows, in constant time:
/// all 64 windows are processed with the same four squarings and one
/// multiplication, and the window value is looked up by scanning the 16-entry
/// table with a mask. Used with secret nonces (`r`, `h`).
///
/// 256 squarings + 64 multiplications + 14 table entries, instead of the 256
/// squarings + 256 multiplications of the bit-at-a-time form.
pub fn f12Pow(a: Fp12, e: Fp) Fp12 {
    var table: [16]Fp12 = undefined;
    table[0] = bn.f12One();
    table[1] = a;
    var t: usize = 2;
    while (t < 16) : (t += 1) table[t] = bn.f12Mul(table[t - 1], a);

    var r = bn.f12One();
    var i: usize = 256;
    while (i > 0) {
        i -= 4;
        r = bn.f12Mul(r, r);
        r = bn.f12Mul(r, r);
        r = bn.f12Mul(r, r);
        r = bn.f12Mul(r, r);

        const digit: u4 = @truncate(e >> @intCast(i));
        var sel = bn.f12Zero();
        var k: usize = 0;
        while (k < 16) : (k += 1) {
            // Branchless: keep the table entry whose index matches the digit.
            sel = bn.f12Select(@intFromBool(k == digit), table[k], sel);
        }
        r = bn.f12Mul(r, sel);
    }
    return r;
}

const FROB_FACTORS = [12]Fp{
    0x88ff5c730c0b73a064e54bb6a38b7f78ca1b1aa1217ba25198dafea840a7def7,
    0x2d40a38cf6983351711e5f99520347cc57d778a9f8ff4c8a4c949c7fa2a96686,
    0xb640000002a3a6f0e303ab4ff2eb2052a9f02115caef75e70f738991676af249,
    0xf300000002a3a6f2780272354f8b78f4d5fc11967be65334,
    0xb640000002a3a6f0e303ab4ff2eb2052a9f02115caef75e70f738991676af24a,
    0xf300000002a3a6f2780272354f8b78f4d5fc11967be65333,
    0x771c15a71d319b1651c73e5559865ffbda2ccadd0c9de9ee3c5217d3abd5dbf2,
    0x3f23ea58e5720bdb843c6cfA9c08674947c5c86e0ddd04eda91d8354377b698b,
    0x49db721a269967c4e0a8debc0783182f82555233139e9d63efbd7b54092c756c,
    0x6c648de5dc0a3f2cf55acc93ee0baf159f9d411806dc5177f5b21fd3da24d011,
    0xb640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457c,
    1,
};

/// The `Fp12` Frobenius endomorphism `x -> x^p`.
pub fn frob1(x: Fp12) Fp12 {
    var out = bn.f12Zero();
    out.c2.c1.c1 = bn.mul(x.c2.c1.c1, FROB_FACTORS[0]);
    out.c2.c1.c0 = bn.mul(x.c2.c1.c0, FROB_FACTORS[1]);
    out.c2.c0.c1 = bn.mul(x.c2.c0.c1, FROB_FACTORS[2]);
    out.c2.c0.c0 = bn.mul(x.c2.c0.c0, FROB_FACTORS[3]);
    out.c1.c1.c1 = bn.mul(x.c1.c1.c1, FROB_FACTORS[4]);
    out.c1.c1.c0 = bn.mul(x.c1.c1.c0, FROB_FACTORS[5]);
    out.c1.c0.c1 = bn.mul(x.c1.c0.c1, FROB_FACTORS[6]);
    out.c1.c0.c0 = bn.mul(x.c1.c0.c0, FROB_FACTORS[7]);
    out.c0.c1.c1 = bn.mul(x.c0.c1.c1, FROB_FACTORS[8]);
    out.c0.c1.c0 = bn.mul(x.c0.c1.c0, FROB_FACTORS[9]);
    out.c0.c0.c1 = bn.mul(x.c0.c0.c1, FROB_FACTORS[10]);
    out.c0.c0.c0 = bn.mul(x.c0.c0.c0, FROB_FACTORS[11]);
    return out;
}

fn frob2(x: Fp12) Fp12 {
    return frob1(frob1(x));
}
fn frob3(x: Fp12) Fp12 {
    return frob1(frob2(x));
}
fn frob6(x: Fp12) Fp12 {
    return frob3(frob3(x));
}

fn finalExp(f: Fp12) Fp12 {
    var x = bn.f12Mul(frob6(f), bn.f12Inv(f));
    x = bn.f12Mul(frob2(x), x);

    const ft = f12PowSmall(x, bn.T);
    const ft2 = f12PowSmall(ft, bn.T);
    const ft3 = f12PowSmall(ft2, bn.T);

    const y6 = f12PowSmall(bn.f12Mul(ft3, frob1(ft3)), 36);
    const y5 = f12PowSmall(ft2, 30);
    const y4 = f12PowSmall(bn.f12Mul(frob1(ft2), ft), 18);
    const y3 = f12PowSmall(frob1(ft), 12);
    const y2 = f12PowSmall(frob2(ft2), 6);
    const y1 = bn.f12Mul(x, x);
    const y0 = bn.f12Mul(frob1(x), bn.f12Mul(frob2(x), frob3(x)));

    const num = bn.f12Mul(y2, y0);
    const den = bn.f12Mul(y6, bn.f12Mul(y5, bn.f12Mul(y4, bn.f12Mul(y3, y1))));
    return bn.f12Mul(num, bn.f12Inv(den));
}

const Fp12Point = struct { x: Fp12, y: Fp12 };

fn negF12(a: Fp12) Fp12 {
    return .{ .c2 = bn.f4Neg(a.c2), .c1 = bn.f4Neg(a.c1), .c0 = bn.f4Neg(a.c0) };
}
fn subF12(a: Fp12, b: Fp12) Fp12 {
    return .{ .c2 = bn.f4Sub(a.c2, b.c2), .c1 = bn.f4Sub(a.c1, b.c1), .c0 = bn.f4Sub(a.c0, b.c0) };
}
fn eqF12(a: Fp12, b: Fp12) bool {
    return bn.f12Eq(a, b);
}
fn isZeroF12(a: Fp12) bool {
    return bn.f4IsZero(a.c2) and bn.f4IsZero(a.c1) and bn.f4IsZero(a.c0);
}

fn phi(p: G2) Fp12Point {
    const inv_neg2: Fp = 0x5B2000000151D378EB01D5A7FAC763A290F949A58D3D776DF2B7CD93F1A8A2BE;
    const x = Fp12{
        .c2 = bn.f4Zero(),
        .c1 = .{
            .c1 = .{ .c1 = bn.mul(p.x.c0, inv_neg2), .c0 = p.x.c1 },
            .c0 = bn.f2Zero(),
        },
        .c0 = bn.f4Zero(),
    };
    const y = Fp12{
        .c2 = bn.f4Zero(),
        .c1 = bn.f4Zero(),
        .c0 = .{
            .c1 = .{ .c1 = bn.mul(p.y.c0, inv_neg2), .c0 = p.y.c1 },
            .c0 = bn.f2Zero(),
        },
    };
    return .{ .x = x, .y = y };
}

fn phiInv(p: Fp12Point) G2 {
    const neg2: Fp = bn.P - 2;
    const x = p.x.c1.c1;
    const y = p.y.c0.c1;
    return .{
        .x = .{ .c1 = x.c0, .c0 = bn.mul(x.c1, neg2) },
        .y = .{ .c1 = y.c0, .c0 = bn.mul(y.c1, neg2) },
    };
}

fn pointInf(p: Fp12Point) bool {
    return isZeroF12(p.x) and isZeroF12(p.y);
}

fn gFn(u: Fp12Point, v: Fp12Point, q: Fp12Point) Fp12 {
    if (pointInf(u) or pointInf(v) or pointInf(q)) return bn.f12One();

    var lam: Fp12 = undefined;
    if (eqF12(u.x, v.x)) {
        if (eqF12(u.y, negF12(v.y))) return subF12(q.x, v.x);
        lam = bn.f12Mul(
            bn.f12Mul(f12FromFp(3), bn.f12Mul(v.x, v.x)),
            bn.f12Inv(bn.f12Mul(f12FromFp(2), v.y)),
        );
    } else {
        lam = bn.f12Mul(subF12(u.y, v.y), bn.f12Inv(subF12(u.x, v.x)));
    }
    return subF12(bn.f12Mul(lam, subF12(q.x, v.x)), subF12(q.y, v.y));
}

fn g1ToFp12Point(p: G1) Fp12Point {
    return .{
        .x = f12FromFp(p.x),
        .y = f12FromFp(p.y),
    };
}

const E_A_BITS = "00100000000000000000000000000000000000010000101011101100100111110";

/// A point on the twist `E'(Fp2): y^2 = x^3 + 5u` in Jacobian coordinates.
const G2Jac = struct { x: Fp2, y: Fp2, z: Fp2 };

/// A line function evaluated at `P`, in sparse form.
///
/// The three coefficients are those of `w^0`, `w^-1` and `w^-3`: `a0` sits in
/// the `c0.c0` slot of `Fp12`, while `a1` and `a3` already carry the `1/u`
/// factor that moves `w^-1` / `w^-3` onto the `c2.c1` / `c0.c1` slots.
const Line = struct { a0: Fp2, a1: Fp2, a3: Fp2 };

/// `f * line` for a sparse line function: 13 `Fp2` multiplications instead of
/// the 18 of a full `Fp12` product (the same Karatsuba reduction as
/// `bn.f12Mul`, with the zero coefficients of the line dropped).
fn f12MulLine(f: Fp12, line: Line) Fp12 {
    const s_c2 = Fp4{ .c1 = line.a1, .c0 = bn.f2Zero() }; // line.a1 * v
    const s_c0 = Fp4{ .c1 = line.a3, .c0 = line.a0 };
    const s_sum = Fp4{ .c1 = bn.f2Add(line.a1, line.a3), .c0 = line.a0 };

    const z2 = bn.f4Mul(f.c2, s_c2);
    const z0 = bn.f4Mul(f.c0, s_c0);
    const a2a1 = bn.f4Mul(bn.f4Add(f.c2, f.c1), s_c2);
    const a2a0 = bn.f4Mul(bn.f4Add(f.c2, f.c0), s_sum);
    const a1a0 = bn.f4Mul(bn.f4Add(f.c1, f.c0), s_c0);

    const uz2 = bn.f4ByV(z2);
    const cross2 = bn.f4Sub(a2a1, z2);
    return .{
        .c2 = bn.f4Sub(bn.f4Sub(a2a0, z2), z0),
        .c1 = bn.f4Sub(bn.f4Add(uz2, a1a0), z0),
        .c0 = bn.f4Add(bn.f4ByV(cross2), z0),
    };
}

/// Double `t` and return the tangent line at `t` (both from one set of
/// products). The line is the true tangent line scaled by a non-zero `Fp2`
/// element, which the final exponentiation removes.
fn dblStep(t: G2Jac, p: G1) struct { t: G2Jac, line: Line } {
    const X = t.x;
    const Y = t.y;
    const Z = t.z;

    const A = bn.f2Mul(X, X); // X^2
    const B = bn.f2Mul(Y, Y); // Y^2
    const C = bn.f2Mul(B, B); // Y^4
    const XB = bn.f2Add(X, B);
    const D = bn.f2Dbl(bn.f2Sub(bn.f2Sub(bn.f2Mul(XB, XB), A), C));
    const E = bn.f2Trip(A);
    const F = bn.f2Mul(E, E);
    const X3 = bn.f2Sub(F, bn.f2Dbl(D));
    const Y3 = bn.f2Sub(bn.f2Mul(E, bn.f2Sub(D, X3)), bn.f2Eight(C));
    const Z3 = bn.f2Mul(bn.f2Dbl(Y), Z);

    // l = -y_P + lam x_P w^-1 + (y' - lam x') w^-3 with
    // lam = 3X^2/(2YZ), x' = X/Z^2, y' = Y/Z^3; scaled by 2YZ^3 to clear the
    // denominator:
    //   L = -2YZ^3 y_P + 3X^2Z^2 x_P w^-1 + (2Y^2 - 3X^3) w^-3.
    const Z2 = bn.f2Mul(Z, Z);
    const Z3c = bn.f2Mul(Z2, Z);
    const a0 = bn.f2Neg(bn.f2Dbl(bn.f2Scale(bn.f2Mul(Y, Z3c), p.y)));
    const a1 = bn.f2Trip(bn.f2Scale(bn.f2Mul(A, Z2), p.x));
    const a3 = bn.f2Sub(bn.f2Dbl(B), bn.f2Trip(bn.f2Mul(A, X)));

    return .{
        .t = .{ .x = X3, .y = Y3, .z = Z3 },
        .line = .{ .a0 = a0, .a1 = bn.f2DivU(a1), .a3 = bn.f2DivU(a3) },
    };
}

/// Add the affine point `q` to `t` and return the chord line through `t` and
/// `q` (both from one set of products).
fn addStep(t: G2Jac, q: G2, p: G1) struct { t: G2Jac, line: Line } {
    const X = t.x;
    const Y = t.y;
    const Z = t.z;

    const Z2 = bn.f2Mul(Z, Z);
    const U2 = bn.f2Mul(q.x, Z2); // x_Q Z^2
    const S2 = bn.f2Mul(q.y, bn.f2Mul(Z, Z2)); // y_Q Z^3
    const H = bn.f2Sub(U2, X);
    const HH = bn.f2Mul(H, H);
    const I = bn.f2Quad(HH);
    const J = bn.f2Mul(H, I);
    const R = bn.f2Dbl(bn.f2Sub(S2, Y));
    const V = bn.f2Mul(X, I);
    const X3 = bn.f2Sub(bn.f2Sub(bn.f2Mul(R, R), J), bn.f2Dbl(V));
    const Y3 = bn.f2Sub(bn.f2Mul(R, bn.f2Sub(V, X3)), bn.f2Dbl(bn.f2Mul(Y, J)));
    const ZH = bn.f2Add(Z, H);
    const Z3 = bn.f2Sub(bn.f2Sub(bn.f2Mul(ZH, ZH), Z2), HH);

    // l = -y_P + lam x_P w^-1 + (y' - lam x') w^-3 with
    // lam = (y_Q Z^3 - Y) / (Z (x_Q Z^2 - X)); after scaling by Z^3 (x_Q Z^2 - X) and
    // dividing by Z^2:
    //   L = -Z H y_P + (S2 - Y) x_P w^-1 + (Y x_Q - y_Q Z X) w^-3.
    const a0 = bn.f2Neg(bn.f2Scale(bn.f2Mul(Z, H), p.y));
    const a1 = bn.f2Scale(bn.f2Sub(S2, Y), p.x);
    const a3 = bn.f2Sub(bn.f2Mul(Y, q.x), bn.f2Mul(bn.f2Mul(Z, X), q.y));

    return .{
        .t = .{ .x = X3, .y = Y3, .z = Z3 },
        .line = .{ .a0 = a0, .a1 = bn.f2DivU(a1), .a3 = bn.f2DivU(a3) },
    };
}

/// `t` in affine coordinates; `null` for the point at infinity.
fn g2JacAffine(t: G2Jac) ?G2 {
    if (bn.f2IsZero(t.z)) return null;
    const zinv = bn.f2Inv(t.z);
    const zinv2 = bn.f2Mul(zinv, zinv);
    return .{ .x = bn.f2Mul(t.x, zinv2), .y = bn.f2Mul(t.y, bn.f2Mul(zinv2, zinv)) };
}

/// The doubling/addition chain: `f` after the loop over `E_A_BITS`.
fn millerLoopCore(p: G1, q: G2) Fp12 {
    var f = bn.f12One();
    var t = G2Jac{ .x = q.x, .y = q.y, .z = bn.f2One() };
    var i: usize = 0;
    while (i < E_A_BITS.len) : (i += 1) {
        const step = dblStep(t, p);
        f = f12MulLine(bn.f12Mul(f, f), step.line);
        t = step.t;
        if (E_A_BITS[i] == '1') {
            const add = addStep(t, q, p);
            f = f12MulLine(f, add.line);
            t = add.t;
        }
    }
    return f;
}

/// The Miller loop of the R-ate pairing: the core loop plus the two Frobenius
/// line functions.
fn millerLoop(p: G1, q: G2) Fp12 {
    var f = millerLoopCore(p, q);
    var t = G2Jac{ .x = q.x, .y = q.y, .z = bn.f2One() };
    var i: usize = 0;
    while (i < E_A_BITS.len) : (i += 1) {
        const step = dblStep(t, p);
        t = step.t;
        if (E_A_BITS[i] == '1') t = addStep(t, q, p).t;
    }
    if (g2JacAffine(t)) |t_aff| {
        const pp = g1ToFp12Point(p);
        const qq = phi(q);
        const q1 = Fp12Point{ .x = frob1(qq.x), .y = frob1(qq.y) };
        const q2 = Fp12Point{ .x = frob2(qq.x), .y = negF12(frob2(qq.y)) };

        f = bn.f12Mul(f, gFn(phi(t_aff), q1, pp));
        const t2 = bn.g2Add(t_aff, phiInv(q1));
        f = bn.f12Mul(f, gFn(phi(t2), q2, pp));
    }
    return f;
}

/// The original all-`Fp12` implementation of the pairing, kept as a test
/// oracle for the Jacobian/sparse Miller loop above.
fn pairingReference(p: G1, q: G2) Fp12 {
    const pp = g1ToFp12Point(p);
    const qq = phi(q);

    var f = bn.f12One();
    var t = q;
    var i: usize = 0;
    while (i < E_A_BITS.len) : (i += 1) {
        f = bn.f12Mul(bn.f12Mul(f, f), gFn(phi(t), phi(t), pp));
        t = bn.g2Add(t, t);
        if (E_A_BITS[i] == '1') {
            f = bn.f12Mul(f, gFn(phi(t), qq, pp));
            t = bn.g2Add(t, q);
        }
    }

    const q1 = Fp12Point{ .x = frob1(qq.x), .y = frob1(qq.y) };
    const q2 = Fp12Point{ .x = frob2(qq.x), .y = negF12(frob2(qq.y)) };

    f = bn.f12Mul(f, gFn(phi(t), q1, pp));
    t = bn.g2Add(t, phiInv(q1));
    f = bn.f12Mul(f, gFn(phi(t), q2, pp));

    return finalExp(f);
}

/// Serialize an `Fp12` element to 384 big-endian bytes.
pub fn toBytes(a: Fp12) [384]u8 {
    var out: [384]u8 = undefined;
    var o: usize = 0;
    for ([_]Fp4{ a.c2, a.c1, a.c0 }) |p4| {
        for ([_]Fp2{ p4.c1, p4.c0 }) |p2| {
            std.mem.writeInt(Fp, out[o..][0..32], p2.c1, .big);
            o += 32;
            std.mem.writeInt(Fp, out[o..][0..32], p2.c0, .big);
            o += 32;
        }
    }
    return out;
}

/// The Miller loop value (no final exponentiation) of the R-ate pairing.
pub fn pairingLoopOnly(p: G1, q: G2) Fp12 {
    if (p.x == 0 and p.y == 0) return bn.f12One();
    if (q.x.c1 == 0 and q.x.c0 == 0 and q.y.c1 == 0 and q.y.c0 == 0) return bn.f12One();
    return millerLoop(p, q);
}

/// The optimal R-ate pairing `e(P, Q)` for `P in G1` and `Q in G2`.
pub fn pairing(p: G1, q: G2) Fp12 {
    if (p.x == 0 and p.y == 0) return bn.f12One();
    if (q.x.c1 == 0 and q.x.c0 == 0 and q.y.c1 == 0 and q.y.c0 == 0) return bn.f12One();
    return finalExp(millerLoop(p, q));
}

test "Jacobian Miller loop matches the Fp12 reference" {
    try std.testing.expect(bn.f12Eq(pairing(bn.P1, bn.P2), pairingReference(bn.P1, bn.P2)));

    // A random-looking pair, so the loop also covers non-generator points.
    const k: bn.Fp = 0x9abcdef1234567890abcdef123456789;
    const p = bn.g1Mul(k, bn.P1);
    const q = bn.g2Mul(k, bn.P2);
    try std.testing.expect(bn.f12Eq(pairing(p, q), pairingReference(p, q)));
}

test "exponentiation in 4-bit windows matches the bit-at-a-time form" {
    const g = pairing(bn.P1, bn.P2);
    const e: bn.Fp = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef;

    // f12Pow is the constant-time windowed form; compare against a plain
    // square-and-multiply over the same exponent.
    var expect = bn.f12One();
    var base = g;
    var exp = e;
    while (exp != 0) : (exp >>= 1) {
        if (exp & 1 != 0) expect = bn.f12Mul(expect, base);
        base = bn.f12Mul(base, base);
    }
    try std.testing.expect(bn.f12Eq(f12Pow(g, e), expect));
}
