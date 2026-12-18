//! SM2 public-key encryption (GM/T 0003.4-2012).
//!
//! ```zig
//! const gmlib = @import("gmlib");
//!
//! const key_pair = try gmlib.sm2.KeyPair.generate(io);
//! const ciphertext = try gmlib.sm2.encryption.encrypt(io, allocator, "secret", key_pair.public_key, .c1c3c2);
//! defer ciphertext.deinit(allocator);
//!
//! const plaintext = try gmlib.sm2.encryption.decrypt(allocator, ciphertext, key_pair.private_key);
//! defer {
//!     gmlib.secure.zero(plaintext);
//!     allocator.free(plaintext);
//! }
//! ```
//!
//! Errors: `Error` — see `encrypt` / `decrypt`. `decrypt` returns
//! `error.InvalidMac` when `C3` does not match, and clears the partially
//! decrypted buffer before freeing it.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const SM2 = @import("group.zig").SM2;
const SM3 = @import("../sm3.zig").SM3;
const utils = @import("utils.zig");
const secure = @import("../secure.zig");

/// SM2 Public Key Encryption implementation
/// Based on GM/T 0003.4-2012 standard
/// Ciphertext format options
pub const CiphertextFormat = enum {
    c1c3c2, // C1 || C3 || C2 (standard format)
    c1c2c3, // C1 || C2 || C3 (alternative format)
};

/// Errors returned by the SM2 public-key encryption API.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`;
/// this set is a subset of it.
pub const Error = error{
    /// The plaintext with which to encrypt is empty (GM/T 0003.4-2012 requires
    /// `klen > 0`).
    EmptyMessage,
    /// The public key, the ciphertext point `C1`, or an intermediate point was
    /// the identity element.
    IdentityElement,
    /// A serialized ciphertext is shorter than the 97-byte minimum
    /// (`C1(65) || C3(32)`), or `klen == 0`.
    InvalidLength,
    /// `C1` is not a valid point on the SM2 curve.
    InvalidPoint,
    /// The private key drives `d * C1` to the identity element.
    InvalidKey,
    /// The KDF produced an all-zero key stream, which the standard forbids.
    KDFComputationFailed,
    /// `C3` did not match `SM3(x2 || M || y2)`: wrong key, wrong ciphertext,
    /// or a tampered message.
    InvalidMac,
} || std.mem.Allocator.Error;

/// SM2 ciphertext structure
///
/// `c2` is heap-allocated by `encrypt`/`fromBytes` and owned by the value;
/// release it with `deinit`. The bytes are ciphertext (public data), so they
/// are not cleared before the free.
pub const Ciphertext = struct {
    c1: [65]u8, // Uncompressed point (0x04 + 32 bytes x + 32 bytes y)
    c2: []u8, // Encrypted message (same length as plaintext)
    c3: [32]u8, // MAC value (SM3 hash)
    format: CiphertextFormat,

    /// Get total ciphertext length
    ///
    /// Errors: none.
    pub fn getLength(self: Ciphertext) usize {
        return 65 + self.c2.len + 32; // C1 + C2 + C3
    }

    /// Serialize ciphertext to bytes
    ///
    /// Errors: `OutOfMemory`.
    pub fn toBytes(self: Ciphertext, allocator: std.mem.Allocator) Error![]u8 {
        const total_len = self.getLength();
        var result = try allocator.alloc(u8, total_len);

        switch (self.format) {
            .c1c3c2 => {
                // C1 || C3 || C2
                @memcpy(result[0..65], &self.c1);
                @memcpy(result[65..97], &self.c3);
                @memcpy(result[97..], self.c2);
            },
            .c1c2c3 => {
                // C1 || C2 || C3
                @memcpy(result[0..65], &self.c1);
                @memcpy(result[65 .. 65 + self.c2.len], self.c2);
                @memcpy(result[65 + self.c2.len ..], &self.c3);
            },
        }

        return result;
    }

    /// Create ciphertext from bytes
    ///
    /// Errors: `InvalidLength` (fewer than 97 bytes), `OutOfMemory`.
    pub fn fromBytes(
        allocator: std.mem.Allocator,
        bytes: []const u8,
        format: CiphertextFormat,
    ) Error!Ciphertext {
        if (bytes.len < 97) return error.InvalidLength; // Minimum: C1(65) + C3(32)

        const message_len = bytes.len - 97; // Total - C1 - C3
        const c2 = try allocator.alloc(u8, message_len);

        var result = Ciphertext{
            .c1 = undefined,
            .c2 = c2,
            .c3 = undefined,
            .format = format,
        };

        switch (format) {
            .c1c3c2 => {
                // C1 || C3 || C2
                @memcpy(&result.c1, bytes[0..65]);
                @memcpy(&result.c3, bytes[65..97]);
                @memcpy(result.c2, bytes[97..]);
            },
            .c1c2c3 => {
                // C1 || C2 || C3
                @memcpy(&result.c1, bytes[0..65]);
                @memcpy(result.c2, bytes[65 .. 65 + message_len]);
                @memcpy(&result.c3, bytes[65 + message_len ..]);
            },
        }

        return result;
    }

    /// Release `c2`. The buffer holds ciphertext, not key material, so it is
    /// simply freed.
    ///
    /// Errors: none.
    pub fn deinit(self: Ciphertext, allocator: std.mem.Allocator) void {
        allocator.free(self.c2);
    }
};

/// Encrypt a message using SM2 public key encryption
/// Implements the encryption process as specified in GM/T 0003.4-2012
///
/// Errors: `EmptyMessage`, `IdentityElement` (public key is the identity),
/// `OutOfMemory`. Nonce/point-derivation failures retry with a fresh nonce
/// instead of surfacing as errors.
///
/// The returned ciphertext owns `c2`; release it with `Ciphertext.deinit`.
pub fn encrypt(
    io: std.Io,
    allocator: std.mem.Allocator,
    message: []const u8,
    public_key: SM2,
    format: CiphertextFormat,
) Error!Ciphertext {
    if (message.len == 0) return error.EmptyMessage;

    // Verify public key is valid
    try public_key.rejectIdentity();

    while (true) {
        // Step 1: Generate random k ∈ [1, n-1]
        var k_bytes = SM2.scalar.random(io, .big);
        defer secure.zeroValue([32]u8, &k_bytes);
        var k_scalar = SM2.scalar.Scalar.fromBytes(k_bytes, .big) catch continue;
        defer secure.zeroValue(@TypeOf(k_scalar), &k_scalar);

        if (k_scalar.isZero()) continue;

        // Step 2: Compute C1 = k * G
        const c1_point = SM2.basePoint.mul(k_bytes, .big) catch continue;
        const c1_bytes = c1_point.toUncompressedSec1();

        // Step 3: Check if h * PB = O (should not happen for valid public key)
        // h = 1 for SM2 curve, so this is just checking if PB is the identity
        public_key.rejectIdentity() catch continue;

        // Step 4: Compute k * PB = (x2, y2)
        var kpb_point = public_key.mul(k_bytes, .big) catch continue;
        defer secure.zeroValue(@TypeOf(kpb_point), &kpb_point);
        var kpb_coords = kpb_point.affineCoordinates();
        defer secure.zeroValue(@TypeOf(kpb_coords), &kpb_coords);

        // Step 5: Compute t = KDF(x2 || y2, klen)
        var kdf_input: [64]u8 = undefined;
        defer secure.zero(&kdf_input);
        @memcpy(kdf_input[0..32], &kpb_coords.x.toBytes(.big));
        @memcpy(kdf_input[32..64], &kpb_coords.y.toBytes(.big));

        const t = utils.kdf(allocator, &kdf_input, message.len) catch continue;
        defer {
            secure.zero(t);
            allocator.free(t);
        }

        // Check if t is all zeros (constant time: t is key material)
        if (secure.isAllZero(t)) continue;

        // Step 6: Compute C2 = M ⊕ t
        var c2 = try allocator.alloc(u8, message.len);
        for (message, t, 0..) |m_byte, t_byte, i| {
            c2[i] = m_byte ^ t_byte;
        }

        // Step 7: Compute C3 = SM3(x2 || M || y2)
        var hasher = SM3.init(.{});
        defer secure.zeroValue(SM3, &hasher);
        hasher.update(&kpb_coords.x.toBytes(.big));
        hasher.update(message);
        hasher.update(&kpb_coords.y.toBytes(.big));
        const c3 = hasher.finalResult();

        return Ciphertext{
            .c1 = c1_bytes,
            .c2 = c2,
            .c3 = c3,
            .format = format,
        };
    }
}

/// Decrypt a ciphertext using SM2 private key
/// Implements the decryption process as specified in GM/T 0003.4-2012
///
/// Errors: `InvalidPoint` (`C1` is not on the curve or is the identity),
/// `InvalidKey` (`d * C1` is the identity), `KDFComputationFailed`,
/// `InvalidMac` (`C3` mismatch), `InvalidLength`, `OutOfMemory`.
///
/// The returned plaintext buffer is owned by the caller. On `InvalidMac` the
/// partially decrypted buffer is cleared before being freed, so plaintext does
/// not leak back to the allocator; callers should clear their own copy when
/// they are done with it (`secure.zero`).
pub fn decrypt(
    allocator: std.mem.Allocator,
    ciphertext: Ciphertext,
    private_key: [32]u8,
) Error![]u8 {
    var private_key_copy = private_key;
    defer secure.zeroValue([32]u8, &private_key_copy);

    // Step 1: Extract C1 from ciphertext and verify it's a valid point
    const c1_point = SM2.fromSec1(&ciphertext.c1) catch return error.InvalidPoint;
    try c1_point.rejectIdentity();

    // Step 2: Check if h * C1 = O (should not happen for valid C1)
    // h = 1 for SM2 curve, so this is just checking if C1 is the identity

    // Step 3: Compute d * C1 = (x2, y2)
    var dc1_point = c1_point.mul(private_key_copy, .big) catch |err| {
        // 区分错误类型
        if (err == error.IdentityElement) {
            return error.InvalidKey;
        }
        return err;
    };
    defer secure.zeroValue(@TypeOf(dc1_point), &dc1_point);
    var dc1_coords = dc1_point.affineCoordinates();
    defer secure.zeroValue(@TypeOf(dc1_coords), &dc1_coords);

    // Step 4: Compute t = KDF(x2 || y2, klen)
    var kdf_input: [64]u8 = undefined;
    defer secure.zero(&kdf_input);
    @memcpy(kdf_input[0..32], &dc1_coords.x.toBytes(.big));
    @memcpy(kdf_input[32..64], &dc1_coords.y.toBytes(.big));

    const t = try utils.kdf(allocator, &kdf_input, ciphertext.c2.len);
    defer {
        secure.zero(t);
        allocator.free(t);
    }

    // 修复：只检查 KDF 输出是否全为零，而不是是否包含零字节
    // (constant time: t is key material)
    if (secure.isAllZero(t)) return error.KDFComputationFailed;

    // Step 5: Compute M = C2 ⊕ t
    var message = try allocator.alloc(u8, ciphertext.c2.len);
    errdefer {
        secure.zero(message);
        allocator.free(message);
    }
    for (ciphertext.c2, t, 0..) |c2_byte, t_byte, i| {
        message[i] = c2_byte ^ t_byte;
    }

    // Step 6: Compute u = SM3(x2 || M || y2) and verify u = C3
    var hasher = SM3.init(.{});
    defer secure.zeroValue(SM3, &hasher);
    hasher.update(&dc1_coords.x.toBytes(.big));
    hasher.update(message);
    hasher.update(&dc1_coords.y.toBytes(.big));
    const u = hasher.finalResult();

    if (!utils.constantTimeEqual(&u, &ciphertext.c3)) {
        return error.InvalidMac;
    }

    return message;
}

/// Encrypt with specified format (convenience function)
///
/// Errors: same as `encrypt`, plus `OutOfMemory` from serialization.
pub fn encryptWithFormat(
    io: std.Io,
    allocator: std.mem.Allocator,
    message: []const u8,
    public_key: SM2,
    format: CiphertextFormat,
) Error![]u8 {
    const ciphertext = try encrypt(io, allocator, message, public_key, format);
    defer ciphertext.deinit(allocator);

    return try ciphertext.toBytes(allocator);
}

/// Decrypt with specified format (convenience function)
///
/// Errors: same as `decrypt`, plus `InvalidLength` from parsing `C1`/`C3`.
pub fn decryptWithFormat(
    allocator: std.mem.Allocator,
    ciphertext_bytes: []const u8,
    private_key: [32]u8,
    format: CiphertextFormat,
) Error![]u8 {
    const ciphertext = try Ciphertext.fromBytes(allocator, ciphertext_bytes, format);
    defer ciphertext.deinit(allocator);

    return try decrypt(allocator, ciphertext, private_key);
}
