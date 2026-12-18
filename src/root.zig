//! gmlib — Chinese national cryptography (GM/T) primitives in Zig.
//!
//! Top-level module aggregating SM2 (signature, encryption, key exchange),
//! SM3, SM4, SM9, ZUC and the `secure` helpers. The unified error taxonomy for
//! the public API is [`GmError`].

const std = @import("std");

/// SM3 hash and HMAC (GM/T 0004-2012).
pub const sm3 = @import("./sm3.zig");
/// SM4 block cipher and its modes of operation (GM/T 0002-2012).
pub const sm4 = @import("./sm4.zig");
/// SM2 public-key cryptography: signature, encryption, key exchange (GM/T 0003-2012).
pub const sm2 = @import("./sm2.zig");
/// SM9 identity-based cryptography (GM/T 0044-2016).
pub const sm9 = @import("./sm9.zig");
/// ZUC stream cipher, EEA3, EIA3 and ZUC-256 (GM/T 0001-2012).
pub const zuc = @import("./zuc.zig");
/// Constant-time comparison and memory-zeroing helpers.
pub const secure = @import("./secure.zig");
/// Cryptographically secure random bytes (the library's single entropy source).
pub const random = @import("./random.zig");
/// Minimal ASN.1 DER encoder/decoder.
pub const der = @import("./der.zig");
/// PEM (RFC 7468) encoding and decoding.
pub const pem = @import("./pem.zig");
/// Version metadata and the `Version` struct.
pub const version_info = @import("./version.zig");

/// Library version (see `version_info.Version`).
pub const version = version_info.current;

/// Library version rendered as `"major.minor.patch"`, e.g. `"0.2.0"`.
pub const version_string = version_info.string;

/// Return the library version as a newly allocated string.
///
/// Errors: `OutOfMemory`.
pub fn getVersion(allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
    return allocator.dupe(u8, version_string);
}

/// Unified error taxonomy for the public API.
///
/// Every error a public function may return is expected to be one of the names
/// below (or a `std.crypto` error re-exported in this list), so callers can
/// reason about failures uniformly instead of matching ad-hoc names.
/// Modules expose narrower sets that are subsets of this one — for example
/// `sm9.standard.Error`, `sm9.hash.HashError` and `sm9.pairing.PairingError`
/// — and the tests at the bottom of this file assert that relationship.
pub const GmError = error{
    /// Encoded key, point or signature bytes are malformed (bad tag, wrong
    /// prefix, trailing garbage, ...).
    InvalidEncoding,
    /// A byte string or output length was wrong for the requested operation.
    InvalidLength,
    /// An argument was syntactically fine but semantically unusable.
    InvalidInput,
    /// A private key, user key, master key or scalar is unusable (zero, or it
    /// drives the computation to the identity element).
    InvalidKey,
    /// A nonce/random scalar is outside [1, n-1], or a derived scalar was zero.
    InvalidNonce,
    /// An identity (SM9 ID) is empty or otherwise unusable.
    InvalidIdentity,
    /// A curve point is not on the expected curve or not in the subgroup.
    InvalidPoint,
    /// An encoded signature could not be parsed (e.g. malformed DER).
    InvalidSignature,
    /// Signature or key-confirmation verification failed. Used where an API
    /// signals verification failure through an error union rather than a bool.
    VerificationFailed,
    /// A ciphertext is structurally invalid (bad C1, truncated, ...).
    InvalidCiphertext,
    /// A MAC / authentication tag check failed.
    InvalidMac,
    /// An empty plaintext or message where the standard forbids it.
    EmptyMessage,
    /// Pairing-related computation failed (degenerate input, ...).
    PairingFailed,
    /// The KDF produced an all-zero key stream, which SM2/SM9 forbid.
    KDFComputationFailed,
    /// A key-exchange role or usage flag was inconsistent with the other side.
    InvalidRole,
    /// The identity element was encountered where a non-identity point or
    /// scalar is required (also produced by `std.crypto` field inversion).
    IdentityElement,
    /// No square root exists in the field (from `std.crypto`).
    NotSquare,
    /// A field element was not in canonical form (from `std.crypto`).
    NonCanonical,
    /// Memory allocation failed.
    OutOfMemory,
};

test {
    std.testing.refAllDecls(@This());
}

/// Comptime check: every name in `Sub` also appears in [`GmError`].
fn assertSubsetOfGmError(comptime Sub: type, comptime label: []const u8) void {
    @setEvalBranchQuota(100000);
    const supers = errorNames(GmError);
    for (errorNames(Sub)) |sub| {
        var found = false;
        for (supers) |sup| {
            if (std.mem.eql(u8, sub, sup)) found = true;
        }
        if (!found) {
            @compileError(label ++ ": error `" ++ sub ++ "` is missing from GmError");
        }
    }
}

fn errorNames(comptime E: type) []const [:0]const u8 {
    return @typeInfo(E).error_set.error_names orelse @compileError("unresolved error set");
}

/// Comptime check for functions with an inferred error set: whatever they can
/// return must also be a `GmError` name.
fn assertFnErrorsSubsetOfGmError(comptime f: anytype, comptime label: []const u8) void {
    const ret = @typeInfo(@TypeOf(f)).@"fn".return_type.?;
    assertSubsetOfGmError(@typeInfo(ret).error_union.error_set, label);
}

test "module error sets are subsets of GmError" {
    comptime {
        assertSubsetOfGmError(sm9.standard.Error, "sm9.standard.Error");
        assertSubsetOfGmError(sm9.hash.HashError, "sm9.hash.HashError");
        assertSubsetOfGmError(sm9.pairing.PairingError, "sm9.pairing.PairingError");
        // SM2 modules declare their error sets explicitly so the names are
        // part of the public API and documented on each function.
        assertSubsetOfGmError(sm2.signature.SignError, "sm2.signature.SignError");
        assertSubsetOfGmError(sm2.signature.VerifyError, "sm2.signature.VerifyError");
        assertSubsetOfGmError(sm2.encryption.Error, "sm2.encryption.Error");
        assertSubsetOfGmError(sm2.key_exchange.Error, "sm2.key_exchange.Error");
        assertSubsetOfGmError(sm2.kp.Error, "sm2.kp.Error");
        assertSubsetOfGmError(sm2.utils.KdfError, "sm2.utils.KdfError");
    }
}

test "SM2 inferred error sets are subsets of GmError" {
    comptime {
        assertFnErrorsSubsetOfGmError(sm2.signature.sign, "sm2.signature.sign");
        assertFnErrorsSubsetOfGmError(sm2.signature.verify, "sm2.signature.verify");
        assertFnErrorsSubsetOfGmError(sm2.encryption.encrypt, "sm2.encryption.encrypt");
        assertFnErrorsSubsetOfGmError(sm2.encryption.decrypt, "sm2.encryption.decrypt");
        assertFnErrorsSubsetOfGmError(sm2.utils.kdf, "sm2.utils.kdf");
        assertFnErrorsSubsetOfGmError(sm2.utils.decodeSignatureDER, "sm2.utils.decodeSignatureDER");
        assertFnErrorsSubsetOfGmError(sm2.utils.encodeSignatureDER, "sm2.utils.encodeSignatureDER");
    }
}

test "remaining public error sets are subsets of GmError" {
    comptime {
        assertFnErrorsSubsetOfGmError(sm2.key_exchange.keyExchangeInitiator, "sm2.key_exchange.keyExchangeInitiator");
        assertFnErrorsSubsetOfGmError(sm2.key_exchange.keyExchangeResponder, "sm2.key_exchange.keyExchangeResponder");
        assertFnErrorsSubsetOfGmError(sm2.key_exchange.ephemeralKeyFromSec1, "sm2.key_exchange.ephemeralKeyFromSec1");
        assertFnErrorsSubsetOfGmError(sm2.KeyPair.fromPrivateKey, "sm2.KeyPair.fromPrivateKey");
        assertFnErrorsSubsetOfGmError(sm2.kp.publicKeyFromSec1, "sm2.kp.publicKeyFromSec1");
        assertFnErrorsSubsetOfGmError(sm2.SM2.fromSec1, "sm2.SM2.fromSec1");
        assertFnErrorsSubsetOfGmError(sm2.SM2.rejectIdentity, "sm2.SM2.rejectIdentity");
        assertFnErrorsSubsetOfGmError(sm2.SM2.mul, "sm2.SM2.mul");
    }
}
test "GmError names are unique and capitalized" {
    const names = errorNames(GmError);
    for (names, 0..) |a, i| {
        try std.testing.expect(a.len > 0);
        try std.testing.expect(std.ascii.isUpper(a[0]));
        for (names[i + 1 ..]) |b| {
            try std.testing.expect(!std.mem.eql(u8, a, b));
        }
    }
}

test "SM9 standard error names are pinned" {
    // Renaming one of these is a public API break.
    comptime {
        const expected = [_][]const u8{
            "EmptyMessage",
            "InvalidCiphertext",
            "InvalidIdentity",
            "InvalidKey",
            "InvalidLength",
            "InvalidMac",
            "InvalidNonce",
        };
        const actual = errorNames(sm9.standard.Error);
        for (expected) |want| {
            var found = false;
            for (actual) |err| {
                if (std.mem.eql(u8, want, err)) found = true;
            }
            if (!found) @compileError("sm9.standard.Error no longer has `" ++ want ++ "`");
        }
    }
}
