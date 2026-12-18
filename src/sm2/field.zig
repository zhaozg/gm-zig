//! The SM2 base field `Fp` (Montgomery form, constant-time operations).
//!
//! This is the arithmetic layer behind `group.zig`; most users only touch it
//! through `sm2.SM2` and the signature/encryption APIs.

const std = @import("std");
const common = @import("../common.zig");

const Field = common.Field;

/// The SM2 base-field element type (`Fp`, p = 2^256 - 2^224 - 2^96 + 2^64 - 1) in Montgomery form.
pub const Fe = Field(.{
    .fiat = @import("sm2_64.zig"),
    .field_order = 0xfffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff,
    .field_bits = 256,
    .saturated_bits = 256,
    .encoded_length = 32,
});
