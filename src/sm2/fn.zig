//! The SM2 scalar field `Fn` (the group order, Montgomery form).
//!
//! Same structure as `fp.zig`: `mul`, `square`, `add`, `sub` and `opp` are
//! hand-written by `montgomery.zig`, everything else comes from the
//! fiat-generated `sm2_scalar_64.zig`. The modulus here is
//! `n = 0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123`,
//! whose low limb is not `-1`, so the reduction needs the Montgomery
//! multiplier `-n^-1 mod 2^64` and costs four more multiplies than `Fp`'s.

const Arithmetic = @import("montgomery.zig").Arithmetic;

/// The `Fn` operations: `sm2_scalar_64.zig` with `mul`, `square`, `add`, `sub`
/// and `opp` replaced by the hand-written versions of `montgomery.zig`.
pub const impl = Arithmetic(@import("sm2_scalar_64.zig"), .{
    0x53bbf40939d54123,
    0x7203df6b21c6052b,
    0xffffffffffffffff,
    0xfffffffeffffffff,
});
