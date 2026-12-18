//! SM9 Identity-Based Cryptography (GM/T 0044-2016).
//!
//! The public API is `sm9.standard`; the previous simplified implementation
//! has been removed.

const std = @import("std");
/// The SM9 implementation modules (`bn`, `pairing`, `standard`, `hash`).
pub const mod = @import("sm9/mod.zig");

/// BN254 field and curve arithmetic.
pub const bn = mod.bn;
/// The R-ate pairing on BN254.
pub const pairing = mod.pairing;
/// The SM9 standard API: key extraction, signature, encryption, key agreement.
pub const standard = mod.standard;
/// SM9 hash functions `H1`, `H2`, `H` and the SM3-based KDF.
pub const hash = mod.hash;

/// Signing master key pair.
pub const SignMaster = mod.SignMaster;
/// Encryption master key pair.
pub const EncryptMaster = mod.EncryptMaster;
/// An SM9 signature `(h, S)`.
pub const Signature = mod.Signature;
/// An SM9 ciphertext `(C1, C2, C3)`.
pub const Ciphertext = mod.Ciphertext;
/// Which side of the SM9 key-agreement exchange a caller is.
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

/// Algorithm metadata (name, description, standard, author, license).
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
