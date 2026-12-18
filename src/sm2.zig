//! SM2 public-key cryptography (GM/T 0003-2012): signature, encryption,
//! key exchange and key pairs.

const std = @import("std");

// Export SM2 algorithm modules
/// The SM2 curve group: points in Jacobian coordinates.
pub const SM2 = @import("sm2/group.zig").SM2;
/// Key-pair generation, validation and zeroization.
pub const kp = @import("sm2/keypair.zig");
/// SM2 digital signature (GM/T 0003.2-2012).
pub const signature = @import("sm2/signature.zig");
/// SM2 key exchange protocol (GM/T 0003.3-2012).
pub const key_exchange = @import("sm2/key_exchange.zig");
/// SM2 public-key encryption (GM/T 0003.4-2012).
pub const encryption = @import("sm2/encryption.zig");
/// Shared SM2 helpers: KDF, ZA pre-hash and DER signature encoding.
pub const utils = @import("sm2/utils.zig");
/// Convenience alias of `kp.KeyPair`.
pub const KeyPair = kp.KeyPair;

/// Library version of the SM2 module (shared with the rest of `gmlib`).
pub const version = @import("version.zig").current;

/// Library version rendered as `"major.minor.patch"`.
pub const version_string = @import("version.zig").string;

/// Return the library version as a newly allocated string.
///
/// Errors: `OutOfMemory`.
pub fn getVersion(allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
    return allocator.dupe(u8, version_string);
}
