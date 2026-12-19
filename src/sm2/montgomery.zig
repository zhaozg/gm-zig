//! Hand-written Montgomery arithmetic for the two SM2 moduli.
//!
//! `sm2_64.zig` (the base field) and `sm2_scalar_64.zig` (the scalar field)
//! are fiat-generated: correct and constant time, but generic. They treat the
//! modulus as four arbitrary limbs, and the code they produce spends most of
//! its instructions on carry bookkeeping — a Montgomery multiplication comes
//! out at 278 instructions for a 4-limb field, with stack spills and
//! `setb`/`movzbl` pairs that materialise each carry into a register.
//!
//! `Arithmetic(fiat, modulus)` returns the same namespace with `mul`,
//! `square`, `add`, `sub` and `opp` replaced by versions written here:
//!
//! * [`mul`] — separate (SOS) form: the full 512-bit product first
//!   ([`product`]), then [`redc`]. Four-row schoolbook product; the carries
//!   are chained in `u128` sums, which is what LLVM turns into `mulx` + `adc`.
//! * [`square`] — the same [`redc`] over a product that takes the symmetric
//!   decomposition (3 + 3 + 4 = 10 multiplies instead of 16).
//! * [`add`], [`sub`], [`opp`] — the additive operations, written on `u256`s.
//!   That is where most of the win in this file turned out to be: the
//!   limb-wise forms have to materialise every carry into a register and then
//!   pick between candidates limb by limb, while a `u256` sum is one
//!   `add`/`adc` chain with one flag and the choice is four `cmov`s. `add`
//!   additionally folds its conditional subtraction into the sum itself, so
//!   the comparison and the correction are the same add of `2^256 - modulus`.
//!   Measured (best of 200 blocks): `add` 6.5 ns of latency to 3.6 and 4.3 ns
//!   of throughput to 1.8, `sub` 4.0 to 2.5, `opp` 3.9 to 1.6. A point
//!   doubling makes eighteen of these calls.
//!
//! For the base field, `p == -1 (mod 2^64)` also makes `-p^-1 == 1`, so the
//! Montgomery reduction multiplier is just the limb being cancelled — and the
//! carry out of that cancelled limb is the limb itself, so the first of the
//! four multiplies of each reduction round disappears too.
//!
//! Everything else (the codecs, `divstep`, `nonzero`, `selectznz`) is
//! re-exported from `fiat` unchanged, which keeps the public surface of the
//! returned namespace identical to a fiat module's.

const std = @import("std");
const builtin = @import("builtin");

const mode_is_debug = builtin.mode == .debug;

/// The operations of a fiat module, with `mul`, `square`, `add`, `sub` and
/// `opp` replaced by hand-written ones for `modulus` (four little-endian
/// 64-bit limbs, odd).
pub fn Arithmetic(comptime fiat: type, comptime modulus: [4]u64) type {
    std.debug.assert(modulus[0] % 2 == 1);

    // `-modulus^-1 mod 2^64`: the Montgomery reduction multiplier. Newton's
    // iteration on `x <- x * (2 - n * x)` doubles the number of correct bits
    // each step, so six steps take the initial 1 bit to 64.
    const mont_inv: u64 = comptime blk: {
        var inv: u64 = 1;
        for (0..6) |_| inv *%= 2 -% modulus[0] *% inv;
        break :blk 0 -% inv;
    };
    comptime std.debug.assert(mont_inv *% modulus[0] == 0xffffffffffffffff);

    // `2^256 - modulus`, as four limbs.
    const cval: [4]u64 = comptime blk: {
        const big = @as(comptime_int, 1) << 256;
        const m = @as(comptime_int, modulus[0]) |
            (@as(comptime_int, modulus[1]) << 64) |
            (@as(comptime_int, modulus[2]) << 128) |
            (@as(comptime_int, modulus[3]) << 192);
        const c = big - m;
        break :blk .{
            @truncate(c),
            @truncate(c >> 64),
            @truncate(c >> 128),
            @truncate(c >> 192),
        };
    };

    // The same two values as `u256`s: the limb-wise forms of `add` and `sub`
    // cost about twice what the wide-integer forms do, because a `u256` sum
    // becomes one `add`/`adc` chain and LLVM then selects between the two
    // candidates with four `cmov`s instead of twelve and/or instructions.
    const modulus_256: u256 = comptime toU256(modulus);
    const cval_256: u256 = comptime toU256(cval);

    return struct {
        /// A 256-bit field element in Montgomery form, as four 64-bit limbs.
        pub const MontgomeryDomainFieldElement = fiat.MontgomeryDomainFieldElement;
        /// A 256-bit field element in standard form, as four 64-bit limbs.
        pub const NonMontgomeryDomainFieldElement = fiat.NonMontgomeryDomainFieldElement;

        /// Modular subtraction.
        ///
        /// `a - b`, adding `modulus` back when the subtraction borrows. As a
        /// `u256` the borrow is one flag at the end of the chain, which is
        /// what makes this cheaper than `fiat.sub`'s limb-wise form.
        pub fn sub(
            out: *MontgomeryDomainFieldElement,
            a: MontgomeryDomainFieldElement,
            b: MontgomeryDomainFieldElement,
        ) void {
            @setRuntimeSafety(mode_is_debug);
            const r = @subWithOverflow(toU256(a), toU256(b));
            out.* = fromU256(if (r[1] != 0) r[0] +% modulus_256 else r[0]);
        }

        /// Modular negation: `0 - a`, and `0` stays `0`.
        ///
        /// `mulBase` negates one `y` per window (43 times), so this is worth
        /// the same `u256` treatment as `sub`: 3.9 ns of latency to 1.6.
        pub fn opp(out: *MontgomeryDomainFieldElement, a: MontgomeryDomainFieldElement) void {
            @setRuntimeSafety(mode_is_debug);
            const v = toU256(a);
            out.* = fromU256(if (v != 0) modulus_256 - v else 0);
        }

        /// Leave the Montgomery domain (`fiat.fromMontgomery`).
        pub const fromMontgomery = fiat.fromMontgomery;
        /// Enter the Montgomery domain (`fiat.toMontgomery`).
        pub const toMontgomery = fiat.toMontgomery;
        /// `out = (arg != 0)` (`fiat.nonzero`).
        pub const nonzero = fiat.nonzero;
        /// Conditional move (`fiat.selectznz`).
        pub const selectznz = fiat.selectznz;
        /// Serialize four limbs to big-endian bytes (`fiat.toBytes`).
        pub const toBytes = fiat.toBytes;
        /// Parse big-endian bytes into four limbs (`fiat.fromBytes`).
        pub const fromBytes = fiat.fromBytes;
        /// Set a field element to one (`fiat.setOne`).
        pub const setOne = fiat.setOne;
        /// The modulus as limbs (`fiat.msat`).
        pub const msat = fiat.msat;
        /// One binary-GCD step (`fiat.divstep`), the generic inversion path.
        pub const divstep = fiat.divstep;
        /// Precomputed factor for the `divstep` inversion (`fiat.divstepPrecomp`).
        pub const divstepPrecomp = fiat.divstepPrecomp;

        /// Montgomery multiplication.
        ///
        /// `out = a * b * 2^-256 mod modulus`, `out < modulus`. The 512-bit
        /// product is computed first ([`product`]) and then reduced
        /// ([`redc`]) — the "separate operand scanning" form, which keeps the
        /// two halves of the work independent instead of interleaving them.
        pub fn mul(
            out: *MontgomeryDomainFieldElement,
            a: MontgomeryDomainFieldElement,
            b: MontgomeryDomainFieldElement,
        ) void {
            @setRuntimeSafety(mode_is_debug);
            out.* = redc(product(a, b));
        }

        /// Square, in the Montgomery domain.
        ///
        /// The 512-bit squaring is decomposed into the square of each 128-bit
        /// half (3 multiplies each: `x0^2`, `x0*x1`, `x1^2`) and the product
        /// of the halves (4 multiplies), so 10 multiplies produce the product
        /// where a generic product needs 16:
        ///
        ///     a = lo + hi*2^128,  a^2 = lo^2 + 2*lo*hi*2^128 + hi^2*2^256
        ///
        /// [`redc`] then reduces it.
        pub fn square(out: *MontgomeryDomainFieldElement, a: MontgomeryDomainFieldElement) void {
            @setRuntimeSafety(mode_is_debug);
            out.* = redc(sqr512(a));
        }

        /// Montgomery reduction of a 512-bit product: `t * 2^-256 mod modulus`.
        ///
        /// Four rounds of "cancel limb `i` by adding `m * modulus`", with
        /// `m = -t[i] * modulus^-1`. The cancelled limb itself needs no
        /// arithmetic: by construction `m * modulus[0] + t[i] == 0 (mod 2^64)`,
        /// so only its carry survives — which is `t[i]` itself when
        /// `-modulus^-1 == 1`, the base field.
        ///
        /// The carry out of the four-word add (`c`) can overflow the limb it
        /// lands on; instead of propagating it through every higher limb, it
        /// is kept in `pc` and added to the next round's last limb, which is
        /// the first place it can matter. The result is below `2 * modulus`;
        /// [`finalSub`] finishes it.
        inline fn redc(prod: [8]u64) [4]u64 {
            var t = prod;
            var pc: u64 = 0;
            inline for (0..4) |i| {
                const m = if (mont_inv == 1) t[i] else t[i] *% mont_inv;
                var c: u64 = if (mont_inv == 1)
                    m
                else
                    @truncate((@as(u128, m) * modulus[0] + t[i]) >> 64);
                inline for (1..4) |j| {
                    const s = @as(u128, m) * modulus[j] + t[i + j] + c;
                    t[i + j] = @truncate(s);
                    c = @truncate(s >> 64);
                }
                const s4 = @as(u128, t[i + 4]) + c + pc;
                t[i + 4] = @truncate(s4);
                pc = @truncate(s4 >> 64);
            }
            return finalSub(t[4..8].*, pc);
        }

        /// Subtract `modulus` if the value (four limbs plus a top word) is at
        /// least `modulus`. Constant time: the decision is a `cmov`.
        ///
        /// The value is `d + top * 2^256 < 2 * modulus`, so `d + cval` (with
        /// `cval = 2^256 - modulus`) carries out exactly when the value is at
        /// least `modulus` — the same identity [`add`] uses.
        inline fn finalSub(d: [4]u64, top: u64) [4]u64 {
            const v = toU256(d);
            const rc = @addWithOverflow(v, cval_256);
            const take = (@as(u1, @truncate(top)) | rc[1]) != 0;
            return fromU256(if (take) rc[0] else v);
        }

        /// Modular addition, using the modulus' distance from `2^256`.
        ///
        /// fiat's `add` is add-with-carry followed by a five-word subtraction
        /// of the modulus and five conditional moves; the limb-wise version of
        /// the same idea still came out at 54 instructions, because each carry
        /// has to be materialised into a register (`setb`/`movzbl`) and the
        /// final choice needed three instructions per limb.
        ///
        /// Since `2^256 - modulus` is `cval`,
        ///
        ///   * `s >= modulus`  <=>  `s + cval` carries out of four limbs, and
        ///     the reduced value is exactly `s + cval mod 2^256`;
        ///   * if `a + b` overflowed `2^256`, the answer is `s + cval` too,
        ///     without a carry out.
        ///
        /// So the comparison and the correction are the same add. Written on
        /// `u256`s the two sums are two `add`/`adc` chains with one flag each
        /// and the choice is four `cmov`s: 36 instructions, 6.5 ns of latency
        /// down to 3.6, 4.3 ns of throughput down to 1.8. A point doubling
        /// makes eighteen of these calls, which is why it is worth more than
        /// anything done to the multiplication in this file.
        pub fn add(
            out: *MontgomeryDomainFieldElement,
            a: MontgomeryDomainFieldElement,
            b: MontgomeryDomainFieldElement,
        ) void {
            @setRuntimeSafety(mode_is_debug);
            const r = @addWithOverflow(toU256(a), toU256(b));
            const rc = @addWithOverflow(r[0], cval_256);
            out.* = fromU256(if ((r[1] | rc[1]) != 0) rc[0] else r[0]);
        }
    };
}

/// The 512-bit product `a * b`: four rows of four multiplies, each row
/// carrying into the next limb.
inline fn product(a: [4]u64, b: [4]u64) [8]u64 {
    var t = [8]u64{ 0, 0, 0, 0, 0, 0, 0, 0 };
    inline for (0..4) |i| {
        var c: u64 = 0;
        inline for (0..4) |j| {
            const s = @as(u128, a[i]) * b[j] + t[i + j] + c;
            t[i + j] = @truncate(s);
            c = @truncate(s >> 64);
        }
        t[i + 4] = c;
    }
    return t;
}

/// The 512-bit product `a * a`, in 10 multiplies.
inline fn sqr512(a: [4]u64) [8]u64 {
    const lo: u512 = toU512(sqr128(a[0..2].*));
    const hi: u512 = toU512(sqr128(a[2..4].*));
    const mid: u512 = toU512(mul128(a[0..2].*, a[2..4].*));
    return fromU512(lo + (mid << 129) + (hi << 256));
}

/// `x * x` for a 128-bit `x`, as 256 bits: 3 multiplies.
fn sqr128(x: [2]u64) [4]u64 {
    const x0: u256 = x[0];
    const x1: u256 = x[1];
    return fromU256(@truncate(x0 * x0 + ((x0 * x1) << 65) + (x1 * x1 << 128)));
}

/// `x * y` for 128-bit operands, as 256 bits: 4 multiplies.
fn mul128(x: [2]u64, y: [2]u64) [4]u64 {
    const x0: u256 = x[0];
    const x1: u256 = x[1];
    const y0: u256 = y[0];
    const y1: u256 = y[1];
    return fromU256(@truncate(x0 * y0 + ((x0 * y1 + x1 * y0) << 64) + (x1 * y1 << 128)));
}

fn toU256(a: [4]u64) u256 {
    return @as(u256, a[0]) | (@as(u256, a[1]) << 64) | (@as(u256, a[2]) << 128) | (@as(u256, a[3]) << 192);
}

fn fromU256(x: u256) [4]u64 {
    return .{
        @truncate(x),
        @truncate(x >> 64),
        @truncate(x >> 128),
        @truncate(x >> 192),
    };
}

fn toU512(x: [4]u64) u512 {
    return @as(u512, toU256(x));
}

fn fromU512(x: u512) [8]u64 {
    var out: [8]u64 = undefined;
    inline for (0..8) |i| out[i] = @truncate(x >> @intCast(64 * i));
    return out;
}
