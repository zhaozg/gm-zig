//! The SM2 curve group (`sm2p256v1`): Jacobian point arithmetic, scalar
//! multiplication and SEC1 (de)serialization.
//!
//! ```zig
//! const gmlib = @import("gmlib");
//!
//! var secret_scalar = @as([32]u8, @splat(0));
//! secret_scalar[31] = 1; // scalar 1
//! const point = try gmlib.sm2.SM2.basePoint.mul(secret_scalar, .big);
//! const sec1 = point.toUncompressedSec1();
//! const round_trip = try gmlib.sm2.SM2.fromSec1(&sec1);
//! ```

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const meta = std.meta;
const math = std.math;
const EncodingError = crypto.errors.EncodingError;
const IdentityElementError = crypto.errors.IdentityElementError;
const NonCanonicalError = crypto.errors.NonCanonicalError;
const NotSquareError = crypto.errors.NotSquareError;

/// Group operations over SM2.
pub const SM2 = struct {
    /// The underlying prime field.
    /// Field arithmetic mod the order of the main subgroup.
    pub const scalar = @import("scalar.zig");
    /// Re-export of the SM2 base-field element type.
    pub const Fe = @import("field.zig").Fe;

    x: Fe,
    y: Fe,
    z: Fe = Fe.one,
    is_base: bool = false,

    /// The SM2 base point.
    pub const basePoint = SM2{
        .x = Fe.fromInt(0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7) catch unreachable,
        .y = Fe.fromInt(0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0) catch unreachable,
        .z = Fe.one,
        .is_base = true,
    };

    /// The SM2 neutral element.
    pub const identityElement = SM2{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero };

    // SM2 curve: y² = x³ + ax + b
    // a = -3 = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
    // B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
    /// Curve coefficient `a = p - 3` of the SM2 curve (`sm2p256v1`).
    pub const A = Fe.fromInt(0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC) catch unreachable;
    /// Curve coefficient `b` of the SM2 curve (`sm2p256v1`).
    pub const B = Fe.fromInt(0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93) catch unreachable;

    /// Reject the neutral element.
    ///
    /// Errors: `IdentityElement` if `p` is the neutral element.
    pub fn rejectIdentity(p: SM2) IdentityElementError!void {
        if (p.z.isZero()) {
            return error.IdentityElement;
        }
    }

    /// Create a point from affine coordinates after checking that they match the curve equation.
    ///
    /// Errors: `InvalidEncoding` (coordinates do not satisfy the curve
    /// equation). `(0, 0)` maps to the identity element instead of an error.
    pub fn fromAffineCoordinates(p: AffineCoordinates) EncodingError!SM2 {
        const x = p.x;
        const y = p.y;
        if (x.isZero() and y.isZero()) {
            return SM2.identityElement;
        }

        // 验证曲线方程 y² = x³ + ax + b
        const x3 = x.sq().mul(x);
        const ax = A.mul(x);
        const x3axb = x3.add(ax).add(B);
        const yy = y.sq();
        if (!x3axb.equivalent(yy)) {
            return error.InvalidEncoding;
        }
        return SM2{ .x = x, .y = y, .z = Fe.one };
    }

    /// Create a point from serialized affine coordinates.
    ///
    /// Errors: `NonCanonical` (coordinate >= p), `InvalidEncoding` (point not
    /// on the curve).
    pub fn fromSerializedAffineCoordinates(xs: [32]u8, ys: [32]u8, endian: std.builtin.Endian) (NonCanonicalError || EncodingError)!SM2 {
        const x = try Fe.fromBytes(xs, endian);
        const y = try Fe.fromBytes(ys, endian);
        return fromAffineCoordinates(.{ .x = x, .y = y });
    }

    /// Recover the Y coordinate from the X coordinate.
    ///
    /// Errors: `NotSquare` when `x³ + ax + b` has no square root.
    pub fn recoverY(x: Fe, is_odd: bool) NotSquareError!Fe {
        const x3 = x.sq().mul(x);
        const ax = A.mul(x);
        const x3axb = x3.add(ax).add(B);
        var y = try x3axb.sqrt();
        const yn = y.neg();
        y.cMov(yn, @intFromBool(is_odd) ^ @intFromBool(y.isOdd()));
        return y;
    }

    /// Deserialize a SEC1-encoded point.
    ///
    /// Errors: `InvalidEncoding` (bad tag or length), `NonCanonical`
    /// (coordinate >= p), `NotSquare` (compressed point with no square root).
    pub fn fromSec1(s: []const u8) (EncodingError || NotSquareError || NonCanonicalError)!SM2 {
        if (s.len < 1) return error.InvalidEncoding;
        const encoding_type = s[0];
        const encoded = s[1..];
        switch (encoding_type) {
            0 => {
                if (encoded.len != 0) return error.InvalidEncoding;
                return SM2.identityElement;
            },
            2, 3 => {
                if (encoded.len != 32) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..32].*, .big);
                const y_is_odd = (encoding_type == 3);
                const y = try recoverY(x, y_is_odd);
                return SM2{ .x = x, .y = y, .z = Fe.one };
            },
            4 => {
                if (encoded.len != 64) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..32].*, .big);
                const y = try Fe.fromBytes(encoded[32..64].*, .big);
                return SM2.fromAffineCoordinates(.{ .x = x, .y = y });
            },
            else => return error.InvalidEncoding,
        }
    }

    /// Serialize a point using the compressed SEC-1 format.
    ///
    /// Errors: none. The identity element encodes as a single `0x00` byte.
    pub fn toCompressedSec1(p: SM2) [33]u8 {
        if (p.z.isZero()) {
            var out = @as([33]u8, @splat(0));
            out[0] = 0;
            return out;
        }
        var out: [33]u8 = undefined;
        const xy = p.affineCoordinates();
        out[0] = if (xy.y.isOdd()) 3 else 2;
        out[1..].* = xy.x.toBytes(.big);
        return out;
    }

    /// Serialize a point using the uncompressed SEC-1 format.
    ///
    /// Errors: none.
    pub fn toUncompressedSec1(p: SM2) [65]u8 {
        var out: [65]u8 = undefined;
        out[0] = 4;
        const xy = p.affineCoordinates();
        out[1..33].* = xy.x.toBytes(.big);
        out[33..65].* = xy.y.toBytes(.big);
        return out;
    }

    /// Return a random point.
    ///
    /// Errors: `IdentityElement` if the random scalar was zero (probability
    /// about 2^-256).
    pub fn random(io: std.Io) IdentityElementError!SM2 {
        const n = scalar.random(io, .little);
        return try basePoint.mul(n, .little);
    }

    /// Flip the sign of the X coordinate.
    pub fn neg(p: SM2) SM2 {
        return .{ .x = p.x, .y = p.y.neg(), .z = p.z };
    }

    /// Double a SM2 point.
    // Corrected doubling algorithm for SM2 using Jacobian coordinates
    /// Point doubling in Jacobian coordinates, specialised for `a = -3`.
    pub fn dbl(p: SM2) SM2 {
        if (p.z.isZero()) {
            return SM2.identityElement;
        }

        // Jacobian doubling specialized for a = -3.
        const delta = p.z.sq();
        const gamma = p.y.sq();
        const beta = p.x.mul(gamma);
        // 3·(X - Z²)(X + Z²), with the multiplication by 3 as an add.
        const t = p.x.sub(delta).mul(p.x.add(delta));
        const alpha = t.add(t).add(t);
        const x3 = alpha.sq().sub(beta.dbl().dbl().dbl());
        const z3 = p.y.add(p.z).sq().sub(gamma).sub(delta);
        const y3 = alpha.mul(beta.dbl().dbl().sub(x3)).sub(gamma.sq().dbl().dbl().dbl());

        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Add SM2 points, the second being specified using affine coordinates.
    /// 由于有限域运算的特性，缺少这个因子会导致后续计算不匹配。
    pub fn addMixed(p: SM2, q: AffineCoordinates) SM2 {
        if (q.x.isZero() and q.y.isZero()) {
            return p;
        }
        if (p.z.isZero()) {
            return .{ .x = q.x, .y = q.y, .z = Fe.one };
        }

        const z1z1 = p.z.sq();
        const n2 = q.x.mul(z1z1);
        const s2 = q.y.mul(p.z).mul(z1z1);

        if (p.x.equivalent(n2)) {
            return if (p.y.equivalent(s2)) p.dbl() else SM2.identityElement;
        }

        const h = n2.sub(p.x);
        const hh = h.sq();
        const h3 = h.mul(hh);
        // 修复1: 移除r的dbl()
        const r = s2.sub(p.y);
        const v = p.x.mul(hh);

        // 修复2: 移除h3的dbl()
        const x3 = r.sq().sub(h3).sub(v.dbl());
        // 修复3: 移除p.y.mul(h3)的dbl()
        const y3 = r.mul(v.sub(x3)).sub(p.y.mul(h3));
        // 修复4: 移除z3的dbl()
        const z3 = p.z.mul(h);

        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Add SM2 points.
    pub fn add(p: SM2, q: SM2) SM2 {
        if (p.z.isZero()) return q;
        if (q.z.isZero()) return p;

        const z1z1 = p.z.sq();
        const z2z2 = q.z.sq();
        const n1 = p.x.mul(z2z2);
        const n2 = q.x.mul(z1z1);
        const s1 = p.y.mul(q.z).mul(z2z2);
        const s2 = q.y.mul(p.z).mul(z1z1);

        if (n1.equivalent(n2)) {
            return if (s1.equivalent(s2)) p.dbl() else SM2.identityElement;
        }

        const h = n2.sub(n1);
        const hh = h.sq(); // H²
        const h3 = h.mul(hh); // H³
        const r = s2.sub(s1);
        const v = n1.mul(hh); // U1 * H²

        const x3 = r.sq().sub(h3).sub(v.dbl());
        const y3 = r.mul(v.sub(x3)).sub(s1.mul(h3)); // 修正：移除多余的.dbl()
        const z3 = p.z.mul(q.z).mul(h); // 修正：Z3 = H * Z1 * Z2

        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Subtract SM2 points.
    pub fn sub(p: SM2, q: SM2) SM2 {
        return p.add(q.neg());
    }

    /// Subtract SM2 points, the second being specified using affine coordinates.
    pub fn subMixed(p: SM2, q: AffineCoordinates) SM2 {
        return p.addMixed(q.neg());
    }

    /// Return affine coordinates.
    pub fn affineCoordinates(p: SM2) AffineCoordinates {
        if (p.z.isZero()) {
            return AffineCoordinates.identityElement;
        }
        // Points that are already affine (parsed public keys, the generator)
        // need no inversion.
        if (p.z.equivalent(Fe.one)) {
            return .{ .x = p.x, .y = p.y };
        }
        const zinv = p.z.invert();
        const zinv2 = zinv.sq(); // Z⁻²
        const zinv3 = zinv2.mul(zinv); // Z⁻³
        const x = p.x.mul(zinv2); // X / Z²
        const y = p.y.mul(zinv3); // Y / Z³
        return .{ .x = x, .y = y };
    }

    /// Return the same point in affine form (`z = 1`).
    ///
    /// This pays one field inversion now so that every later
    /// `affineCoordinates`, `toUncompressedSec1` or `Z_A` user hash on the
    /// point is free: `affineCoordinates` returns at once when `z == 1`. A
    /// point that is already affine, or the identity element, is returned
    /// unchanged (no inversion).
    ///
    /// `KeyPair` normalises its public key once at generation time for that
    /// reason; a point from `mul` is Jacobian and would otherwise invert
    /// again on every signature or verification.
    ///
    /// Errors: none.
    pub fn toAffine(p: SM2) SM2 {
        if (p.z.isZero() or p.z.equivalent(Fe.one)) return p;
        const xy = p.affineCoordinates();
        return .{ .x = xy.x, .y = xy.y, .z = Fe.one, .is_base = p.is_base };
    }

    /// Return true if both coordinate sets represent the same point.
    pub fn equivalent(a: SM2, b: SM2) bool {
        // 都是无穷远点
        if (a.z.isZero() and b.z.isZero()) return true;
        // 一个无穷远点，一个不是
        if (a.z.isZero() or b.z.isZero()) return false;

        // 转换到仿射坐标进行比较
        const z1z1 = a.z.sq();
        const z2z2 = b.z.sq();
        const n1 = a.x.mul(z2z2); // X1 * Z2²
        const n2 = b.x.mul(z1z1); // X2 * Z1²
        const s1 = a.y.mul(b.z).mul(z2z2); // Y1 * Z2³
        const s2 = b.y.mul(a.z).mul(z1z1); // Y2 * Z1³

        return n1.equivalent(n2) and s1.equivalent(s2);
    }

    /// Constant-time conditional move: `p.* = c == 1 ? a : p.*`.
    pub fn cMov(p: *SM2, a: SM2, c: u1) void {
        p.x.cMov(a.x, c);
        p.y.cMov(a.y, c);
        p.z.cMov(a.z, c);
    }

    /// Swap the endianness of a 32-byte array.
    fn orderSwap(s: [32]u8) [32]u8 {
        var t = s;
        for (0..16) |i| {
            const j = 31 - i;
            const tmp = t[i];
            t[i] = t[j];
            t[j] = tmp;
        }
        return t;
    }

    /// Bits per window of the fixed-base table.
    const comb_bits = 6;
    /// Windows needed to cover a 256-bit scalar (`43 * 6 = 258 >= 256`).
    const comb_windows = (256 + comb_bits - 1) / comb_bits;
    /// Largest magnitude a signed window digit takes: `2^(comb_bits - 1)`.
    const comb_half = @as(usize, 1) << (comb_bits - 1);
    /// Table entries per window: the multiples `0..comb_half` of the window
    /// base. The odd sign is applied for free by flipping `y`, so a 6-bit
    /// signed digit needs 33 entries where an unsigned one would need 64.
    const comb_entries = comb_half + 1;
    /// Windows normalised per batch inversion: bounds the build's stack use
    /// (the 1419 entries are built 8 windows at a time, 6 inversions total).
    const comb_group = 8;

    const CombTable = struct {
        var points: [comb_windows * comb_entries]AffineCoordinates = undefined;
        var ready: bool = false;
    };

    /// Normalise `n` Jacobian points to affine with one field inversion
    /// (Montgomery's trick). The identity entries (`z == 0`) are left as the
    /// affine identity and do not enter the running product.
    fn batchToAffine(comptime n: usize, points: *const [n]SM2, out: *[n]AffineCoordinates) void {
        var prefix: [n]Fe = undefined;
        var prod = Fe.one;
        for (points, 0..) |p, i| {
            prefix[i] = prod;
            if (!p.z.isZero()) prod = prod.mul(p.z);
        }
        var inv_prod = prod.invert();
        var i = n;
        while (i > 0) {
            i -= 1;
            const p = points[i];
            if (p.z.isZero()) {
                out[i] = AffineCoordinates.identityElement;
                continue;
            }
            const zinv = inv_prod.mul(prefix[i]);
            inv_prod = inv_prod.mul(p.z);
            const zinv2 = zinv.sq();
            out[i] = .{ .x = p.x.mul(zinv2), .y = p.y.mul(zinv2).mul(zinv) };
        }
    }

    /// Constant-time lookup of `points[digit]` (scan of the whole table, so
    /// neither the address nor the timing depends on `digit`).
    fn selectAffine(points: []const AffineCoordinates, digit: usize) AffineCoordinates {
        var x = Fe.zero;
        var y = Fe.zero;
        for (points, 0..) |pt, i| {
            const m: u1 = @intFromBool(digit == i);
            x.cMov(pt.x, m);
            y.cMov(pt.y, m);
        }
        return .{ .x = x, .y = y };
    }

    /// Build `group` windows of the table, starting at window `first`.
    ///
    /// The group is a comptime constant so the `flat`/`prefix` scratch arrays
    /// stay small (8 windows = 264 points, ~34 KB together) and one inversion
    /// normalises all of them.
    fn buildCombGroup(comptime first: usize, comptime group: usize, bases_aff: *const [comb_windows]AffineCoordinates) void {
        const n = group * comb_entries;
        var flat: [n]SM2 = undefined;
        for (0..group) |gi| {
            const base_aff = bases_aff[first + gi];
            flat[gi * comb_entries] = SM2.identityElement;
            var acc = SM2.identityElement;
            var d: usize = 1;
            while (d < comb_entries) : (d += 1) {
                acc = if (d == 1) SM2{ .x = base_aff.x, .y = base_aff.y } else acc.addMixed(base_aff);
                flat[gi * comb_entries + d] = acc;
            }
        }
        batchToAffine(n, &flat, CombTable.points[first * comb_entries ..][0..n]);
    }

    /// Fill the fixed-base table: window `w` holds the affine multiples
    /// `0..32` of `2^(6w)·G`.
    ///
    /// Two stages, each batched so that it costs one inversion per batch
    /// instead of one per point: the 43 window bases are computed with
    /// doublings and normalised together (1 inversion), then the entries of
    /// each group of 8 windows (6 inversions). 7 inversions in total, against
    /// the 43 a per-window normalisation would pay.
    fn buildCombTable() void {
        var bases: [comb_windows]SM2 = undefined;
        var acc = SM2.basePoint;
        for (0..comb_windows) |w| {
            bases[w] = acc;
            var k: usize = 0;
            while (k < comb_bits) : (k += 1) acc = acc.dbl();
        }
        var bases_aff: [comb_windows]AffineCoordinates = undefined;
        batchToAffine(comb_windows, &bases, &bases_aff);

        comptime var first: usize = 0;
        inline while (first < comb_windows) {
            const group = @min(comb_group, comb_windows - first);
            buildCombGroup(first, group, &bases_aff);
            first += group;
        }
    }

    fn ensureCombTable() void {
        if (CombTable.ready) return;
        buildCombTable();
        CombTable.ready = true;
    }

    /// Multiply the generator by a scalar, in constant time, from the
    /// precomputed window table.
    ///
    /// The scalar is recoded into 43 signed digits `d_w` in
    /// `[-32, 31]` with a carry into the next window, so
    /// `s = sum d_w * 2^(6w)`. The digit's sign costs nothing — it flips the
    /// `y` coordinate through a conditional move — which is what lets a
    /// 6-bit window need only 33 table entries (90 KB) instead of 64 windows
    /// of 16 entries (64 KB). Fewer windows means fewer mixed additions: 43
    /// against 64, measured 19.9 -> 14.3 us on the same machine (see
    /// docs/performance.md).
    ///
    /// The lookup is a scan of the whole window (constant time in the digit);
    /// the additions it feeds are the generic `addMixed`, as before.
    fn mulBase(s: [32]u8) SM2 {
        ensureCombTable();
        const k = mem.readInt(u256, &s, .little);
        var r = SM2.identityElement;
        var carry: usize = 0;
        for (0..comb_windows) |w| {
            const chunk: usize = @as(u8, @truncate(k >> @intCast(comb_bits * w))) & (2 * comb_half - 1);
            const v: usize = chunk + carry;
            // v in [0, 2 * comb_half]: `negative` says the signed digit is
            // negative, and |digit| = 2 * comb_half - v when it is. Written
            // with wrapping arithmetic so that it stays branchless (the value
            // is a function of the secret scalar).
            const negative: u1 = @intFromBool(v > comb_half - 1);
            const mag = v +% @as(usize, negative) *% ((2 * comb_half) -% (2 *% v));
            var q = selectAffine(CombTable.points[w * comb_entries ..][0..comb_entries], mag);
            const y_negated = q.y.neg();
            q.y.cMov(y_negated, negative);
            carry = negative;
            r = r.addMixed(q);
        }
        return r;
    }

    /// Constant-time multiplication by a secret scalar: 4-bit fixed window, one
    /// mixed addition per window and four doublings between windows.
    ///
    /// The window table is kept in Jacobian coordinates. Converting it to
    /// affine would need one field inversion (~15 us), which is more than the
    /// handful of extra multiplications the un-normalised additions cost.
    fn mulWindow(p: SM2, s: [32]u8) SM2 {
        if (p.z.isZero()) return SM2.identityElement;
        var table: [16]SM2 = undefined;
        table[0] = SM2.identityElement;
        table[1] = p;
        var d: usize = 2;
        while (d < 16) : (d += 1) table[d] = table[d - 1].add(p);

        var r = SM2.identityElement;
        var w: usize = 64;
        while (w > 0) {
            w -= 1;
            var k: usize = 0;
            while (k < 4) : (k += 1) r = r.dbl();
            const byte = s[w / 2];
            const nobble: u4 = if (w % 2 == 0) @truncate(byte) else @truncate(byte >> 4);
            r = r.add(selectJacobian(&table, nobble));
        }
        return r;
    }

    /// Constant-time lookup of `points[digit]` (scan of the whole table).
    fn selectJacobian(points: *const [16]SM2, digit: u4) SM2 {
        var p = SM2.identityElement;
        for (0..16) |i| {
            const m: u1 = @intFromBool(@as(usize, digit) == i);
            p.cMov(points[i], m);
        }
        return p;
    }

    /// Multiply an elliptic curve point by a scalar.
    ///
    /// Errors: `IdentityElement` if the result is the identity element.
    pub fn mul(p: SM2, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!SM2 {
        const s = if (endian == .little) s_ else orderSwap(s_);
        const result = if (p.is_base) mulBase(s) else mulWindow(p, s);
        try result.rejectIdentity();
        return result;
    }

    /// Variable-time multiplication by a public scalar: 5-bit wNAF, ~256
    /// doublings and ~43 additions. The odd-multiple table stays in Jacobian
    /// coordinates so that building it needs no inversion.
    fn mulWnaf(p: SM2, s: [32]u8) SM2 {
        if (p.z.isZero()) return SM2.identityElement;
        const p2 = p.dbl();
        var table: [8]SM2 = undefined;
        table[0] = p;
        var j: usize = 1;
        while (j < 8) : (j += 1) table[j] = table[j - 1].add(p2);

        var n: u512 = std.mem.readInt(u256, &s, .little);
        var digits: [257]i8 = @splat(0);
        var i: usize = 0;
        while (n != 0 and i < digits.len) : (i += 1) {
            if ((n & 1) == 1) {
                var d: i16 = @intCast(n & 31);
                if (d > 16) d -= 32;
                digits[i] = @intCast(d);
                if (d > 0) {
                    n -= @as(u512, @intCast(d));
                } else {
                    n += @as(u512, @intCast(-d));
                }
            }
            n >>= 1;
        }

        var r = SM2.identityElement;
        var k = digits.len;
        while (k > 0) {
            k -= 1;
            r = r.dbl();
            const d = digits[k];
            if (d != 0) {
                const idx: usize = @intCast((@abs(@as(i16, d)) - 1) / 2);
                const q = if (d > 0) table[idx] else table[idx].neg();
                r = r.add(q);
            }
        }
        return r;
    }

    /// Multiply an elliptic curve point by a *PUBLIC* scalar *IN VARIABLE TIME*
    /// This can be used for signature verification.
    ///
    /// Errors: `IdentityElement` if the result is the identity element.
    pub fn mulPublic(p: SM2, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!SM2 {
        const s = if (endian == .little) s_ else orderSwap(s_);
        const result = if (p.is_base) mulBase(s) else mulWnaf(p, s);
        try result.rejectIdentity();
        return result;
    }

    /// Double-base multiplication of public parameters - Compute (p1*s1)+(p2*s2) *IN VARIABLE TIME*
    /// This can be used for signature verification.
    ///
    /// When `p1` is the generator, `s1*G` comes from the fixed-base comb (no
    /// doublings at all) and only `s2*p2` needs the wNAF doubling chain, so the
    /// two products are computed separately: an interleaved wNAF chain would
    /// share the 256 doublings of `s2*p2` but would have to add ~43 mixed
    /// additions for `G` that the comb does not need, which measures slower.
    ///
    /// Errors: `IdentityElement` if either product or the sum is the identity.
    pub fn mulDoubleBasePublic(p1: SM2, s1: [32]u8, p2: SM2, s2: [32]u8, endian: std.builtin.Endian) IdentityElementError!SM2 {
        const r1 = try p1.mulPublic(s1, endian);
        const r2 = try p2.mulPublic(s2, endian);
        const result = r1.add(r2);
        try result.rejectIdentity();
        return result;
    }

    /// Affine `(x, y)` coordinates of a curve point.
    pub const AffineCoordinates = struct {
        x: SM2.Fe,
        y: SM2.Fe,

        /// Identity element in affine coordinates.
        pub const identityElement = AffineCoordinates{ .x = Fe.zero, .y = Fe.zero };

        /// Negate an affine point (`y -> p - y`).
        pub fn neg(p: AffineCoordinates) AffineCoordinates {
            return .{ .x = p.x, .y = p.y.neg() };
        }

        fn cMov(p: *AffineCoordinates, a: AffineCoordinates, c: u1) void {
            p.x.cMov(a.x, c);
            p.y.cMov(a.y, c);
        }
    };
};
