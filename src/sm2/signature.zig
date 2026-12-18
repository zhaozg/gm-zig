//! SM2 digital signature (GM/T 0003.2-2012).
//!
//! ```zig
//! const gmlib = @import("gmlib");
//!
//! // `io` comes from `std.process.Init.io` (or any `std.Io` you already have);
//! // it is used to draw the per-signature nonce from the system CSPRNG.
//! const key_pair = try gmlib.sm2.KeyPair.generate(io);
//! const options = gmlib.sm2.signature.SignatureOptions{}; // default user ID
//!
//! const sig = try gmlib.sm2.signature.sign(io, "message", key_pair.private_key, key_pair.public_key, options);
//! const ok = try gmlib.sm2.signature.verify("message", sig, key_pair.public_key, options);
//! ```
//!
//! Errors: see `SignError` and `VerifyError`. Verification failures are reported
//! as `false` (not an error); `verify` only errors on malformed input.
//!
//! A key that signs more than once should use `Signer`, which caches the
//! `(1 + d)^-1 mod n` inversion every signature would otherwise repeat.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const SM2 = @import("group.zig").SM2;
const SM3 = @import("../sm3.zig").SM3;
const utils = @import("utils.zig");
const secure = @import("../secure.zig");
const kp = @import("keypair.zig");
const KeyPair = kp.KeyPair;
const Scalar = SM2.scalar.Scalar;

/// Errors returned by `sign`.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`.
pub const SignError = error{
    /// `.precomputed` hash mode expects the message argument to be a 32-byte
    /// hash.
    InvalidLength,
    /// The private key is not a canonical scalar encoding (>= n).
    NonCanonical,
    /// The private key is usable as a scalar but cannot sign: `1 + d = 0 mod n`
    /// (that is `d = n - 1`), where the signing equation has no solution.
    InvalidKey,
};

/// Errors returned by `verify`.
pub const VerifyError = error{
    /// `.precomputed` hash mode expects the message argument to be a 32-byte
    /// hash.
    InvalidLength,
    /// The public key is the identity element (or the computed point collapsed
    /// to it).
    IdentityElement,
};

/// SM2 Digital Signature
pub const Signature = struct {
    r: [32]u8,
    s: [32]u8,

    /// Encode signature as raw bytes (R || S, 64 bytes total)
    ///
    /// Errors: none.
    pub fn toBytes(self: Signature) [64]u8 {
        var result: [64]u8 = undefined;
        @memcpy(result[0..32], &self.r);
        @memcpy(result[32..64], &self.s);
        return result;
    }

    /// Create signature from raw bytes
    ///
    /// Errors: none. Range checks on `r` and `s` happen in `verify`.
    pub fn fromBytes(bytes: [64]u8) Signature {
        return Signature{
            .r = bytes[0..32].*,
            .s = bytes[32..64].*,
        };
    }

    /// Encode signature in DER format
    ///
    /// Errors: `OutOfMemory`.
    pub fn toDER(self: Signature, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return try utils.encodeSignatureDER(allocator, self.r, self.s);
    }

    /// Create signature from DER format
    ///
    /// Errors: `InvalidSignature` (malformed DER).
    pub fn fromDER(der_bytes: []const u8) error{InvalidSignature}!Signature {
        const decoded = try utils.decodeSignatureDER(der_bytes);
        return Signature{
            .r = decoded.r,
            .s = decoded.s,
        };
    }
};

/// SM2 signature context for pre-computed hash
pub const SignatureOptions = struct {
    user_id: ?[]const u8 = null, // If null, uses default "1234567812345678"
    hash_type: enum { sm3, precomputed } = .sm3,
};

/// The digest `e` of `message`, reduced to a scalar.
///
/// A hash is uniform over 2^256 and therefore not always a canonical scalar
/// (it is >= n about one time in 2^32); GM/T 0003.2 computes
/// `r = (e + x1) mod n`, so the digest is reduced mod n rather than rejected.
///
/// Errors: `InvalidLength` (precomputed hash mode with a non-32-byte message).
fn hashScalar(message: []const u8, public_key: SM2, options: SignatureOptions) error{InvalidLength}!Scalar {
    var message_hash: [32]u8 = undefined;

    switch (options.hash_type) {
        .precomputed => {
            if (message.len != 32) return error.InvalidLength;
            @memcpy(&message_hash, message);
        },
        .sm3 => {
            // Get user ID (default if not provided)
            const user_id = options.user_id orelse "1234567812345678";

            // Get public key coordinates
            const pub_coords = public_key.affineCoordinates();
            const pub_x = pub_coords.x.toBytes(.big);
            const pub_y = pub_coords.y.toBytes(.big);

            // Compute user hash Z_A
            const za = utils.computeUserHash(user_id, pub_x, pub_y);

            // Compute e = SM3(Z_A || M)
            var hasher = SM3.init(.{});
            hasher.update(&za);
            hasher.update(message);
            message_hash = hasher.finalResult();
        },
    }

    return Scalar.reduce32(message_hash, .big);
}

/// The signing loop of GM/T 0003.2-2012, with the per-key inversions already
/// computed: `d` is the private key scalar and `one_plus_d_inverse` is
/// `(1 + d)^-1 mod n`.
///
/// Nonce and point failures retry with a fresh nonce, so this always returns a
/// signature.
fn signWithInverse(
    io: std.Io,
    e_scalar: Scalar,
    d: Scalar,
    one_plus_d_inverse: Scalar,
) Signature {
    while (true) {
        // Step 1: Generate random k
        var k_bytes = SM2.scalar.random(io, .big);
        defer secure.zeroValue([32]u8, &k_bytes);
        var k = Scalar.fromBytes(k_bytes, .big) catch continue;
        defer secure.zeroValue(Scalar, &k);

        // Ensure k is not zero
        if (k.isZero()) continue;

        // Step 2: Compute (x1, y1) = k * G
        const point = SM2.basePoint.mul(k_bytes, .big) catch continue;
        const coords = point.affineCoordinates();
        const x1_bytes = coords.x.toBytes(.big);

        // Step 3: Compute r = (e + x1) mod n
        const x1_scalar = Scalar.fromBytes(x1_bytes, .big) catch continue;
        const r_scalar = e_scalar.add(x1_scalar);
        const r_bytes = r_scalar.toBytes(.big);

        // Check if r = 0 or r + k = n
        if (r_scalar.isZero()) continue;

        const r_plus_k = r_scalar.add(k);
        if (r_plus_k.equivalent(Scalar.zero)) continue;

        // Step 4: Compute s = (1 + d)^(-1) * (k - r * d) mod n
        var r_times_d = r_scalar.mul(d);
        defer secure.zeroValue(Scalar, &r_times_d);
        var k_minus_rd = k.sub(r_times_d);
        defer secure.zeroValue(Scalar, &k_minus_rd);
        var s_scalar = one_plus_d_inverse.mul(k_minus_rd);
        defer secure.zeroValue(Scalar, &s_scalar);
        const s_bytes = s_scalar.toBytes(.big);

        // Check if s = 0
        if (s_scalar.isZero()) continue;

        return Signature{
            .r = r_bytes,
            .s = s_bytes,
        };
    }
}

/// Sign a message using SM2 digital signature algorithm
/// Implements the signing process as specified in GM/T 0003.2-2012
///
/// Errors: `InvalidLength` (precomputed hash mode with a non-32-byte message),
/// `NonCanonical` (private key >= n), `InvalidKey` (private key = n - 1, where
/// `1 + d = 0` has no inverse). Nonce/point failures retry internally with a
/// fresh nonce rather than surfacing as errors.
///
/// This computes `(1 + d)^-1 mod n` on every call; a key that signs more than
/// once should use `Signer`, which caches it.
pub fn sign(
    io: std.Io,
    message: []const u8,
    private_key: [32]u8,
    public_key: SM2,
    options: SignatureOptions,
) SignError!Signature {
    // Keep the caller's parameter untouched, but clear our copy of it.
    var private_key_copy = private_key;
    defer secure.zeroValue([32]u8, &private_key_copy);

    const e_scalar = try hashScalar(message, public_key, options);

    // Convert private key to scalar
    var d = try Scalar.fromBytes(private_key_copy, .big);
    defer secure.zeroValue(Scalar, &d);

    var one_plus_d_inverse = try invertOnePlus(d);
    defer secure.zeroValue(Scalar, &one_plus_d_inverse);

    return signWithInverse(io, e_scalar, d, one_plus_d_inverse);
}

/// `(1 + d)^-1 mod n`, the one inversion a private key needs for signing.
///
/// Errors: `InvalidKey` when `1 + d = 0 mod n` (private key = n - 1), which
/// has no inverse and therefore no valid signature.
fn invertOnePlus(d: Scalar) SignError!Scalar {
    const one_plus_d = Scalar.one.add(d);
    if (one_plus_d.isZero()) return error.InvalidKey;
    return one_plus_d.invert();
}

/// An SM2 private key with `(1 + d)^-1 mod n` precomputed.
///
/// Every signature solves `s = (1 + d)^-1 * (k - r*d) mod n`, so `sign` pays
/// one scalar-field inversion per call (~10 us) besides the curve work; a key
/// that signs repeatedly can keep that inverse instead. `Signer.init` costs
/// one inversion, and `Signer.sign` then skips it — from the second signature
/// on the cache pays for itself (~56 us per signature becomes ~46 us).
///
/// ```zig
/// var signer = try gmlib.sm2.signature.Signer.init(key_pair.private_key);
/// defer signer.deinit(); // wipe d and the cached inverse
///
/// const sig = try signer.sign(io, "message", key_pair.public_key, options);
/// ```
pub const Signer = struct {
    /// Private key scalar `d`.
    d: Scalar,
    /// `(1 + d)^-1 mod n`, cached across signatures.
    one_plus_d_inverse: Scalar,

    /// Precompute `(1 + d)^-1 mod n` for `private_key`.
    ///
    /// Errors: `NonCanonical` (private key >= n), `InvalidKey` (private
    /// key = n - 1).
    pub fn init(private_key: [32]u8) SignError!Signer {
        var signer: Signer = undefined;
        signer.d = try Scalar.fromBytes(private_key, .big);
        errdefer secure.zeroValue(Scalar, &signer.d);
        signer.one_plus_d_inverse = try invertOnePlus(signer.d);
        return signer;
    }

    /// Sign `message` with the cached inverse.
    ///
    /// Errors: `InvalidLength` (precomputed hash mode with a non-32-byte
    /// message). Nonce/point failures retry internally, as in `sign`.
    pub fn sign(
        self: *const Signer,
        io: std.Io,
        message: []const u8,
        public_key: SM2,
        options: SignatureOptions,
    ) SignError!Signature {
        const e_scalar = try hashScalar(message, public_key, options);
        return signWithInverse(io, e_scalar, self.d, self.one_plus_d_inverse);
    }

    /// Overwrite the private key scalar and the cached inverse with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *Signer) void {
        secure.zeroValue(Scalar, &self.d);
        secure.zeroValue(Scalar, &self.one_plus_d_inverse);
    }

    /// Alias for `zeroize`, for callers that use `deinit` consistently.
    ///
    /// Errors: none.
    pub fn deinit(self: *Signer) void {
        self.zeroize();
    }
};

/// Verify an SM2 digital signature
/// Implements the verification process as specified in GM/T 0003.2-2012
///
/// Returns `false` for invalid `r`/`s` (zero, >= n, or `r + s == 0`) and for
/// signatures that do not match; the final `R == r` comparison is
/// constant-time.
///
/// Errors: `InvalidLength` (precomputed hash mode with a non-32-byte message),
/// `IdentityElement` (public key is the identity element).
pub fn verify(
    message: []const u8,
    signature: Signature,
    public_key: SM2,
    options: SignatureOptions,
) VerifyError!bool {
    // Verify public key is valid
    try public_key.rejectIdentity();

    // Convert signature components to scalars
    const r_scalar = Scalar.fromBytes(signature.r, .big) catch return false;
    const s_scalar = Scalar.fromBytes(signature.s, .big) catch return false;

    // Check if r and s are in valid range [1, n-1]
    if (r_scalar.isZero() or s_scalar.isZero()) return false;

    // e, the digest of the message
    const e_scalar = try hashScalar(message, public_key, options);

    // Step 1: Compute t = (r + s) mod n
    const t_scalar = r_scalar.add(s_scalar);

    // Check if t = 0
    if (t_scalar.isZero()) return false;

    // Step 2: Compute (x1', y1') = s*G + t*PA
    const s_bytes = s_scalar.toBytes(.big);
    const t_bytes = t_scalar.toBytes(.big);

    const point = SM2.mulDoubleBasePublic(SM2.basePoint, s_bytes, public_key, t_bytes, .big) catch return false;

    // Step 3: Compute R = (e + x1') mod n
    const coords = point.affineCoordinates();
    const x1_prime_bytes = coords.x.toBytes(.big);

    const x1_prime_scalar = Scalar.fromBytes(x1_prime_bytes, .big) catch return false;
    const R_scalar = e_scalar.add(x1_prime_scalar);
    const R_bytes = R_scalar.toBytes(.big);

    // Step 4: Verify R = r
    return utils.constantTimeEqual(&R_bytes, &signature.r);
}
