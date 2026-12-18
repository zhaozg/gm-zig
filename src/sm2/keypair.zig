//! SM2 key pairs: generation, SEC1 import/export and zeroization.
//!
//! ```zig
//! const gmlib = @import("gmlib");
//!
//! var key_pair = try gmlib.sm2.KeyPair.generate(io);
//! defer key_pair.zeroize(); // wipe the private key when done
//!
//! const sec1_uncompressed = key_pair.getPublicKeyUncompressed(); // 65 bytes
//! const public_key = try gmlib.sm2.SM2.fromSec1(&sec1_uncompressed);
//! ```
//!
//! Errors: `Error` (a subset of `GmError`), plus `std.crypto` errors from point
//! decoding/validation.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const SM2 = @import("group.zig").SM2;
const SM3 = @import("../sm3.zig").SM3;
const utils = @import("utils.zig");
const secure = @import("../secure.zig");
const IdentityElementError = std.crypto.errors.IdentityElementError;

/// Errors returned by the SM2 key-pair helpers.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`;
/// this set is a subset of it.
pub const Error = error{
    /// A scalar multiplied by `G` (or a supplied point) was the identity
    /// element.
    IdentityElement,
    /// A supplied point is not on the SM2 curve or has an invalid SEC1 tag.
    InvalidEncoding,
    /// No square root exists for the recovered `y` coordinate.
    NotSquare,
    /// A coordinate or scalar is not in canonical form (>= p or >= n).
    NonCanonical,
};

/// SM2 Key Pair
///
/// `public_key` is kept in affine form (`z == 1`): the scalar multiplication
/// that produces it returns Jacobian coordinates, and `SM2.toAffine` pays the
/// one field inversion here so that every later use — the `Z_A` user hash of
/// each signature and verification, SEC1 export, key exchange — reads the
/// coordinates without inverting again. The inversion is ~10 us of the ~29 us
/// key generation, and the first signature saves that much back.
pub const KeyPair = struct {
    private_key: [32]u8,
    public_key: SM2,

    /// Generate a new SM2 key pair.
    ///
    /// The public key is normalised to affine coordinates
    /// (`SM2.toAffine`), one field inversion.
    ///
    /// Errors: `IdentityElement` if the fresh scalar multiplied by `G` gave
    /// the identity element (probability about 2^-256).
    pub fn generate(io: std.Io) IdentityElementError!KeyPair {
        const private_key = SM2.scalar.random(io, .big);
        const public_key = try SM2.basePoint.mul(private_key, .big);

        return KeyPair{
            .private_key = private_key,
            .public_key = public_key.toAffine(),
        };
    }

    /// Create key pair from existing private key.
    ///
    /// The public key is normalised to affine coordinates
    /// (`SM2.toAffine`), one field inversion.
    ///
    /// Errors: `IdentityElement` (private key is 0 or a multiple of n).
    pub fn fromPrivateKey(private_key: [32]u8) IdentityElementError!KeyPair {
        const public_key = try SM2.basePoint.mul(private_key, .big);

        return KeyPair{
            .private_key = private_key,
            .public_key = public_key.toAffine(),
        };
    }

    /// Get public key as uncompressed SEC1 format (65 bytes)
    ///
    /// Errors: none.
    pub fn getPublicKeyUncompressed(self: KeyPair) [65]u8 {
        return self.public_key.toUncompressedSec1();
    }

    /// Get public key as compressed SEC1 format (33 bytes)
    ///
    /// Errors: none.
    pub fn getPublicKeyCompressed(self: KeyPair) [33]u8 {
        return self.public_key.toCompressedSec1();
    }

    /// Get public key coordinates
    ///
    /// Errors: none.
    pub fn getPublicKeyCoordinates(self: KeyPair) struct { x: [32]u8, y: [32]u8 } {
        const affine = self.public_key.affineCoordinates();
        return .{
            .x = affine.x.toBytes(.big),
            .y = affine.y.toBytes(.big),
        };
    }

    /// Overwrite the private key material with zeros.
    ///
    /// The public key is not secret and is left untouched. Call this before
    /// discarding a key pair that was used to handle real private keys.
    ///
    /// Errors: none.
    pub fn zeroize(self: *KeyPair) void {
        secure.zeroValue([32]u8, &self.private_key);
    }

    /// Alias for `zeroize`, for callers that use `deinit` consistently.
    ///
    /// Errors: none.
    pub fn deinit(self: *KeyPair) void {
        self.zeroize();
    }
};

/// Create public key from coordinates
///
/// Errors: `NonCanonical` (coordinate >= p), `InvalidEncoding` (point not on
/// the curve).
pub fn publicKeyFromCoordinates(x: [32]u8, y: [32]u8) !SM2 {
    const fe_x = try SM2.Fe.fromBytes(x, .big);
    const fe_y = try SM2.Fe.fromBytes(y, .big);
    return try SM2.fromAffineCoordinates(.{ .x = fe_x, .y = fe_y });
}

/// Create public key from SEC1 encoding
///
/// Errors: `InvalidEncoding`, `NotSquare`, `NonCanonical` (malformed SEC1).
pub fn publicKeyFromSec1(sec1_bytes: []const u8) !SM2 {
    return try SM2.fromSec1(sec1_bytes);
}

/// Create public key from private key
///
/// The returned point is in affine form (`SM2.toAffine`), like the one a
/// `KeyPair` holds.
///
/// Errors: `IdentityElement` (private key is 0 or a multiple of n).
pub fn publicKeyFromPrivateKey(private_key: [32]u8) IdentityElementError!SM2 {
    const public_key = try SM2.basePoint.mul(private_key, .big);
    return public_key.toAffine();
}

/// Generate SM2 key pair
///
/// Errors: `IdentityElement` (see `KeyPair.generate`).
pub fn generateKeyPair(io: std.Io) IdentityElementError!KeyPair {
    return KeyPair.generate(io);
}
