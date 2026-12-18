//! SM9 Identity-Based Cryptography (GM/T 0044-2016).
//!
//! The public API is `sm9.standard`; the previous simplified implementation
//! has been removed.

const std = @import("std");
pub const mod = @import("sm9/mod.zig");

pub const bn = mod.bn;
pub const pairing = mod.pairing;
pub const standard = mod.standard;
pub const hash = mod.hash;

pub const SignMaster = mod.SignMaster;
pub const EncryptMaster = mod.EncryptMaster;
pub const Signature = mod.Signature;
pub const Ciphertext = mod.Ciphertext;
pub const KeyExchangeRole = mod.KeyExchangeRole;

/// Library version of the SM9 module (shared with the rest of `gmlib`).
pub const version = @import("version.zig").current;

/// Library version rendered as `"major.minor.patch"`.
pub const version_string = @import("version.zig").string;

/// Return the library version as a newly allocated string.
///
/// Errors: `OutOfMemory`.
pub fn getVersion(allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
    return allocator.dupe(u8, version_string);
}

pub const info = .{
    .name = "SM9-Zig",
    .description = "SM9 Identity-Based Cryptographic Algorithm Implementation in Zig",
    .standard = "GM/T 0044-2016",
    .author = "GM-Zig Project",
    .license = "MIT",
};

/// Algorithm metadata (name, description, standard, author, license).
///
/// Errors: none.
pub fn getInfo() @TypeOf(info) {
    return info;
}
