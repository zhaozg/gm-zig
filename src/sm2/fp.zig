//! The SM2 base field `Fp` (Montgomery form, constant-time operations).
//!
//! This is the arithmetic layer behind `group.zig`; most users only touch it
//! through `sm2.SM2` and the signature/encryption APIs.
//!
//! `mul`, `square`, `add`, `sub` and `opp` are hand-written for
//! `p = 2^256 - 2^224 - 2^96 + 2^64 - 1` (see `montgomery.zig`); the rest of
//! the namespace is the fiat-generated `sm2_64.zig`. `p == -1 (mod 2^64)` makes
//! the Montgomery reduction multiplier exactly the limb being cancelled.

const Arithmetic = @import("montgomery.zig").Arithmetic;

/// The `Fp` operations: `sm2_64.zig` with `mul`, `square`, `add`, `sub` and
/// `opp` replaced by the hand-written versions of `montgomery.zig`.
pub const impl = Arithmetic(@import("sm2_64.zig"), .{
    0xffffffffffffffff,
    0xffffffff00000000,
    0xffffffffffffffff,
    0xfffffffeffffffff,
});
