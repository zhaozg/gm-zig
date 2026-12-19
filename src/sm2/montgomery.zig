//! Hand-written Montgomery arithmetic for the two SM2 moduli.
//!
//! `sm2_64.zig` (the base field) and `sm2_scalar_64.zig` (the scalar field)
//! are fiat-generated: correct and constant time, but generic. They treat the
//! modulus as four arbitrary limbs, and the code they produce spends most of
//! its instructions on carry bookkeeping — a Montgomery multiplication comes
//! out at ~220 instructions for a 4-limb field, with stack spills and
//! `setb`/`movzbl` pairs that materialise each carry into a register.
//!
//! `Arithmetic(fiat, modulus)` returns the same namespace with `mul`,
//! `square` and `add` replaced by versions written here:
//!
//! * [`mul`] — CIOS. The six-word accumulator stays in registers and the
//!   carries are chained in `u128` sums, which is what LLVM turns into
//!   `mulx` + `adc`.
//! * [`square`] — the 512-bit squaring takes the symmetric decomposition
//!   (3 + 3 + 4 = 10 multiplies for the product instead of 16).
//! * [`add`] — the conditional subtraction is folded into a single add of
//!   `2^256 - modulus`: `s + (2^256 - modulus)` carries out exactly when
//!   `s >= modulus`, so the comparison and the correction are one operation.
//!
//! For the base field, `p == -1 (mod 2^64)` also makes `-p^-1 == 1`, so the
//! Montgomery reduction multiplier is just the accumulator's low word and the
//! reduction costs 12 multiplies instead of 16.
//!
//! Everything else (`sub`, `opp`, the codecs, `divstep`) is re-exported from
//! `fiat` unchanged, which keeps the public surface of the returned namespace
//! identical to a fiat module's.

const std = @import("std");
const builtin = @import("builtin");

const mode_is_debug = builtin.mode == .debug;

/// The operations of a fiat module, with `mul`, `square` and `add` replaced by
/// hand-written ones for `modulus` (four little-endian 64-bit limbs, odd).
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

    return struct {
        /// A 256-bit field element in Montgomery form, as four 64-bit limbs.
        pub const MontgomeryDomainFieldElement = fiat.MontgomeryDomainFieldElement;
        /// A 256-bit field element in standard form, as four 64-bit limbs.
        pub const NonMontgomeryDomainFieldElement = fiat.NonMontgomeryDomainFieldElement;

        /// Modular subtraction (`fiat.sub`).
        pub const sub = fiat.sub;
        /// Modular negation (`fiat.opp`).
        pub const opp = fiat.opp;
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

        /// Montgomery multiplication, CIOS form.
        ///
        /// Six words of accumulator hold the running result; each of the four
        /// rounds adds `a[i] * b`, then adds `m * modulus` with
        /// `m = -t[0] * modulus^-1`, and shifts the accumulator down one word.
        /// The low word cancels by construction, so only its carry is kept.
        ///
        /// Postconditions: `out = a * b * 2^-256 mod modulus`, `out < modulus`.
        pub fn mul(
            out: *MontgomeryDomainFieldElement,
            a: MontgomeryDomainFieldElement,
            b: MontgomeryDomainFieldElement,
        ) void {
            @setRuntimeSafety(mode_is_debug);
            var t = [6]u64{ 0, 0, 0, 0, 0, 0 };
            inline for (0..4) |i| {
                const ai = a[i];
                var c: u64 = 0;
                inline for (0..4) |j| {
                    const s = @as(u128, ai) * b[j] + t[j] + c;
                    t[j] = @truncate(s);
                    c = @truncate(s >> 64);
                }
                const s4 = @as(u128, t[4]) + c;
                t[4] = @truncate(s4);
                t[5] = @truncate(s4 >> 64);

                const m = t[0] *% mont_inv;
                const r0 = @as(u128, m) * modulus[0] + t[0];
                var cr: u64 = @truncate(r0 >> 64);
                inline for (1..4) |j| {
                    const s = @as(u128, m) * modulus[j] + t[j] + cr;
                    t[j - 1] = @truncate(s);
                    cr = @truncate(s >> 64);
                }
                const sr = @as(u128, t[4]) + cr;
                t[3] = @truncate(sr);
                t[4] = t[5] + @as(u64, @truncate(sr >> 64));
            }
            out.* = finalSub(t[0..4].*, t[4]);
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
        /// Four rounds of "add `m * modulus`, shift down one word", with `m`
        /// as in [`mul`]. The result is below `2 * modulus`; one conditional
        /// subtraction finishes it.
        fn redc(prod: [8]u64) [4]u64 {
            var t: [9]u64 = undefined;
            t[0..8].* = prod;
            t[8] = 0;
            inline for (0..4) |i| {
                const m = t[i] *% mont_inv;
                var c: u64 = 0;
                inline for (0..4) |j| {
                    const s = @as(u128, m) * modulus[j] + t[i + j] + c;
                    t[i + j] = @truncate(s);
                    c = @truncate(s >> 64);
                }
                inline for (i + 4..9) |k| {
                    const s = @as(u128, t[k]) + c;
                    t[k] = @truncate(s);
                    c = @truncate(s >> 64);
                }
            }
            return finalSub(t[4..8].*, t[8]);
        }

        /// Subtract `modulus` if the value (four limbs plus a top word) is at
        /// least `modulus`. Constant time: the decision is a mask.
        fn finalSub(d: [4]u64, top: u64) [4]u64 {
            var diff: [4]u64 = undefined;
            var borrow: u64 = 0;
            inline for (0..4) |i| {
                const subbed = @as(u128, modulus[i]) + borrow;
                diff[i] = @truncate(@as(u128, d[i]) -% subbed);
                borrow = @intFromBool(@as(u128, d[i]) < subbed);
            }
            // keep the difference iff the value did not fit in four limbs, or
            // the subtraction did not borrow (i.e. value >= modulus)
            const take: u64 = 0 -% @as(u64, @intFromBool(top != 0 or borrow == 0));
            var r: [4]u64 = undefined;
            inline for (0..4) |i| r[i] = (diff[i] & take) | (d[i] & ~take);
            return r;
        }

        /// Modular addition, using the modulus' distance from `2^256`.
        ///
        /// fiat's `add` is add-with-carry followed by a five-word subtraction
        /// of the modulus and five conditional moves: 68 instructions, and two
        /// dependent carry chains that a point doubling pays for every one of
        /// its eighteen additions. Since `2^256 - modulus` is `cval`,
        ///
        ///   * `s >= modulus`  <=>  `s + cval` carries out of four limbs, and
        ///     the reduced value is exactly `s + cval mod 2^256`;
        ///   * if `a + b` overflowed `2^256`, the answer is `s + cval` too,
        ///     without a carry out.
        ///
        /// So the comparison and the correction are the same add: one add for
        /// the sum, one add of `cval`, and a masked select. No branch.
        pub fn add(
            out: *MontgomeryDomainFieldElement,
            a: MontgomeryDomainFieldElement,
            b: MontgomeryDomainFieldElement,
        ) void {
            @setRuntimeSafety(mode_is_debug);
            var s: [4]u64 = undefined;
            var c: u64 = 0;
            inline for (0..4) |i| {
                const t = @as(u128, a[i]) + b[i] + c;
                s[i] = @truncate(t);
                c = @truncate(t >> 64);
            }
            var d: [4]u64 = undefined;
            var c2: u64 = 0;
            inline for (0..4) |i| {
                const t = @as(u128, s[i]) + cval[i] + c2;
                d[i] = @truncate(t);
                c2 = @truncate(t >> 64);
            }
            // take `d` iff the sum carried out of four limbs, or `s + cval` did
            const take: u64 = 0 -% ((c | c2) & 1);
            inline for (0..4) |i| out[i] = (d[i] & take) | (s[i] & ~take);
        }
    };
}

/// The 512-bit product `a * a`, in 10 multiplies.
fn sqr512(a: [4]u64) [8]u64 {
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
