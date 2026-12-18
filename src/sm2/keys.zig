//! SM2 key container formats: PKCS#8 private keys and SubjectPublicKeyInfo
//! public keys, in DER and PEM (RFC 5958, RFC 5280, RFC 5480).
//!
//! The encodings are the ones OpenSSL and GmSSL produce for SM2:
//!
//! ```text
//! PrivateKeyInfo ::= SEQUENCE {
//!     version             INTEGER (0),
//!     privateKeyAlgorithm AlgorithmIdentifier {{id-ecPublicKey, sm2p256v1}},
//!     privateKey          OCTET STRING        -- ECPrivateKey
//! }
//! ECPrivateKey ::= SEQUENCE {
//!     version     INTEGER (1),
//!     privateKey  OCTET STRING (32 bytes),
//!     [0] curve   OBJECT IDENTIFIER OPTIONAL,
//!     [1] public  BIT STRING OPTIONAL
//! }
//! SubjectPublicKeyInfo ::= SEQUENCE {
//!     algorithm        AlgorithmIdentifier {{id-ecPublicKey, sm2p256v1}},
//!     subjectPublicKey BIT STRING             -- 04 || X || Y
//! }
//! ```
//!
//! ```zig
//! const der_key = try gmlib.sm2.keys.encodePrivateKeyDer(allocator, private_key);
//! defer allocator.free(der_key);
//! const pem_key = try gmlib.sm2.keys.encodePrivateKeyPem(allocator, private_key);
//! defer allocator.free(pem_key);
//!
//! var decoded = try gmlib.sm2.keys.decodePrivateKey(allocator, pem_key);
//! defer decoded.deinit(allocator);
//! // decoded.private_key == private_key
//! ```
//!
//! Errors: `InvalidEncoding` (malformed DER/PEM, wrong algorithm OID, a public
//! key that does not match the private key), `InvalidLength`, `OutOfMemory`,
//! `IdentityElement` / `NonCanonical` / `NotSquare` / `InvalidPoint` from the
//! curve arithmetic.

const std = @import("std");
const mem = std.mem;
const der = @import("../der.zig");
const pem = @import("../pem.zig");
const secure = @import("../secure.zig");
const kp = @import("keypair.zig");

/// Object identifier of the SM2 curve (`sm2p256v1`, GM/T 0003-2012).
pub const oid_sm2_curve = "1.2.156.10197.1.301";
/// Object identifier of `id-ecPublicKey` (RFC 5480).
pub const oid_ec_public_key = "1.2.840.10045.2.1";

/// PEM labels used for SM2 keys.
pub const pem_label_private_key = "PRIVATE KEY";
/// PEM label of a SubjectPublicKeyInfo public key.
pub const pem_label_public_key = "PUBLIC KEY";

/// Errors returned by the key-format functions.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`.
pub const Error = error{
    /// The DER/PEM is malformed, the algorithm is not SM2, or the embedded
    /// public key does not belong to the private key.
    InvalidEncoding,
    /// A field had an impossible length (e.g. a private key that is not 32
    /// bytes).
    InvalidLength,
    /// The private key is zero or a multiple of the group order.
    IdentityElement,
    /// A coordinate or scalar was not in canonical form.
    NonCanonical,
    /// The public key is not a valid point on the SM2 curve.
    NotSquare,
    /// The public key point was rejected by the curve arithmetic.
    InvalidPoint,
    /// Allocation failed.
    OutOfMemory,
};

/// A decoded PKCS#8 SM2 private key.
pub const DecodedPrivateKey = struct {
    /// The 32-byte private key (secret; clear it with `secure.zero`).
    private_key: [32]u8,
    /// The SEC1 public key found in the encoding, uncompressed (65 bytes) or
    /// compressed (33 bytes); empty when the optional field was absent.
    public_key: []u8,
    /// True when `public_key` was present and matched the private key.
    public_key_verified: bool,

    /// Free the public key buffer and clear the private key.
    pub fn deinit(self: *DecodedPrivateKey, allocator: std.mem.Allocator) void {
        secure.zeroValue([32]u8, &self.private_key);
        allocator.free(self.public_key);
        self.* = undefined;
    }
};

fn algorithmIdentifier(b: *der.Builder) std.mem.Allocator.Error!void {
    const start = b.mark();
    try b.oid(oid_ec_public_key);
    try b.oid(oid_sm2_curve);
    try b.end(start, der.tag.sequence);
}

/// Encode `private_key` (and the matching public key) as a PKCS#8
/// `PrivateKeyInfo` in DER.
///
/// Errors: `IdentityElement` when the private key is unusable, `OutOfMemory`.
pub fn encodePrivateKeyDer(allocator: std.mem.Allocator, private_key: [32]u8) (std.mem.Allocator.Error || error{IdentityElement})![]u8 {
    var pair = try kp.KeyPair.fromPrivateKey(private_key);
    defer pair.deinit();
    const public_key = pair.getPublicKeyUncompressed();

    var inner = der.Builder.init(allocator);
    defer inner.deinit();
    const inner_start = inner.mark();
    try inner.integerFromU64(1); // ECPrivateKey version
    try inner.octetString(&private_key);
    // The [0] namedCurve field is optional here (the curve is already named in
    // the PrivateKeyInfo algorithm identifier) and OpenSSL omits it, so it is
    // not written; the decoder accepts it either way.
    {
        const pub_start = inner.mark();
        try inner.bitString(&public_key);
        try inner.end(pub_start, der.tag.context(1));
    }
    try inner.end(inner_start, der.tag.sequence);
    const inner_der = try inner.toOwnedSlice();
    defer {
        secure.zero(inner_der);
        allocator.free(inner_der);
    }

    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    try b.integerFromU64(0); // PrivateKeyInfo version
    try algorithmIdentifier(&b);
    try b.octetString(inner_der);
    try b.end(start, der.tag.sequence);
    return b.toOwnedSlice();
}

/// Encode `private_key` as a PKCS#8 PEM block (`-----BEGIN PRIVATE KEY-----`).
///
/// Errors: `IdentityElement`, `OutOfMemory`.
pub fn encodePrivateKeyPem(allocator: std.mem.Allocator, private_key: [32]u8) Error![]u8 {
    const der_bytes = try encodePrivateKeyDer(allocator, private_key);
    defer {
        secure.zero(der_bytes);
        allocator.free(der_bytes);
    }
    return pem.encode(allocator, pem_label_private_key, der_bytes);
}

/// Decode a PKCS#8 SM2 private key from DER.
///
/// When the encoding carries the public key it is checked against the private
/// key, and a mismatch is reported as `InvalidEncoding`.
///
/// Errors: `InvalidEncoding`, `InvalidLength`, `IdentityElement`,
/// `NonCanonical`, `NotSquare`, `InvalidPoint`, `OutOfMemory`.
pub fn decodePrivateKeyDer(allocator: std.mem.Allocator, der_bytes: []const u8) Error!DecodedPrivateKey {
    var r = der.Reader.init(der_bytes);
    const info = try r.nextTag(der.tag.sequence);
    try r.finish();

    var fields = info.reader();
    const version = try fields.nextTag(der.tag.integer);
    if (version.content.len != 1 or version.content[0] != 0) return error.InvalidEncoding;

    const alg = try fields.nextTag(der.tag.sequence);
    try checkSm2Algorithm(alg);

    const key_octets = try fields.nextContent(der.tag.octet_string);

    // ECPrivateKey
    var kr = der.Reader.init(key_octets);
    const ec = try kr.nextTag(der.tag.sequence);
    try kr.finish();

    var kf = ec.reader();
    const ec_version = try kf.nextTag(der.tag.integer);
    if (ec_version.content.len != 1 or ec_version.content[0] != 1) return error.InvalidEncoding;

    const priv = try kf.nextContent(der.tag.octet_string);
    if (priv.len != 32) return error.InvalidLength;

    var public_key: []u8 = @constCast(&[_]u8{});
    var verified = false;
    errdefer allocator.free(public_key);

    while (!kf.atEnd()) {
        const field = try kf.next();
        if (field.id == der.tag.context(0)) {
            var cr = der.Reader.init(field.content);
            const oid = try cr.nextContent(der.tag.oid);
            try cr.finish();
            if (!der.oidEql(oid, oid_sm2_curve)) return error.InvalidEncoding;
        } else if (field.id == der.tag.context(1)) {
            var pr = der.Reader.init(field.content);
            const bits = try pr.nextContent(der.tag.bit_string);
            try pr.finish();
            if (bits.len < 2 or bits[0] != 0) return error.InvalidEncoding;
            const sec1 = bits[1..];
            if (sec1.len != 33 and sec1.len != 65) return error.InvalidLength;
            if (verified) return error.InvalidEncoding; // duplicate field
            public_key = try allocator.dupe(u8, sec1);
            verified = true;
        } else {
            return error.InvalidEncoding;
        }
    }

    var result = DecodedPrivateKey{
        .private_key = priv[0..32].*,
        .public_key = public_key,
        .public_key_verified = false,
    };

    if (verified) {
        var pair = try kp.KeyPair.fromPrivateKey(result.private_key);
        defer pair.deinit();
        const expected = pair.getPublicKeyUncompressed();
        const given = try kp.publicKeyFromSec1(result.public_key);
        given.rejectIdentity() catch return error.InvalidEncoding;
        const given_sec1 = given.toUncompressedSec1();
        if (!secure.constantTimeEqual(&given_sec1, &expected)) {
            // `errdefer` above releases the public key buffer.
            secure.zeroValue([32]u8, &result.private_key);
            return error.InvalidEncoding;
        }
        result.public_key_verified = true;
    }

    return result;
}

/// Decode a PKCS#8 SM2 private key from a PEM block.
///
/// Errors: see `decodePrivateKeyDer`, plus `InvalidEncoding` for malformed
/// PEM.
pub fn decodePrivateKeyPem(allocator: std.mem.Allocator, text: []const u8) Error!DecodedPrivateKey {
    const block = pem.decode(allocator, text) catch |err| switch (err) {
        error.InvalidEncoding => return error.InvalidEncoding,
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer {
        secure.zero(block.der);
        allocator.free(block.der);
        allocator.free(block.label);
    }
    // RFC 7468 also allows the generic "EC PRIVATE KEY" label for the inner
    // ECPrivateKey form; only "PRIVATE KEY" is accepted here.
    if (!mem.eql(u8, block.label, pem_label_private_key)) return error.InvalidEncoding;
    return decodePrivateKeyDer(allocator, block.der);
}

/// Encode a SEC1 public key (65-byte uncompressed or 33-byte compressed) as a
/// SubjectPublicKeyInfo in DER.
///
/// Errors: `InvalidLength` when the SEC1 point has an unexpected size,
/// `OutOfMemory`.
pub fn encodePublicKeyDer(allocator: std.mem.Allocator, sec1: []const u8) (std.mem.Allocator.Error || error{InvalidLength})![]u8 {
    if (sec1.len != 33 and sec1.len != 65) return error.InvalidLength;

    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    try algorithmIdentifier(&b);
    try b.bitString(sec1);
    try b.end(start, der.tag.sequence);
    return b.toOwnedSlice();
}

/// Encode a SEC1 public key as a SubjectPublicKeyInfo PEM block
/// (`-----BEGIN PUBLIC KEY-----`).
///
/// Errors: `InvalidLength`, `OutOfMemory`.
pub fn encodePublicKeyPem(allocator: std.mem.Allocator, sec1: []const u8) (Error || error{InvalidLength})![]u8 {
    const der_bytes = try encodePublicKeyDer(allocator, sec1);
    defer allocator.free(der_bytes);
    return pem.encode(allocator, pem_label_public_key, der_bytes);
}

/// Decode a SubjectPublicKeyInfo in DER, returning the SEC1 point bytes.
///
/// The returned slice borrows `der_bytes` (valid as long as the input is).
///
/// Errors: `InvalidEncoding` (wrong algorithm or malformed DER),
/// `InvalidLength` (a point that is neither 33 nor 65 bytes).
pub fn decodePublicKeyDer(der_bytes: []const u8) (der.DecodeError || error{InvalidLength})![]const u8 {
    var r = der.Reader.init(der_bytes);
    const spki = try r.nextTag(der.tag.sequence);
    try r.finish();

    var fields = spki.reader();
    const alg = try fields.nextTag(der.tag.sequence);
    try checkSm2Algorithm(alg);

    const bits = try fields.nextContent(der.tag.bit_string);
    if (bits.len < 2 or bits[0] != 0) return error.InvalidEncoding;
    const sec1 = bits[1..];
    if (sec1.len != 33 and sec1.len != 65) return error.InvalidLength;
    return sec1;
}

/// Decode a SubjectPublicKeyInfo PEM block, returning the SEC1 point bytes.
///
/// The returned slice borrows `block.der`; free the block with
/// `block.deinit(allocator)` when done.
///
/// Errors: `InvalidEncoding`, `InvalidLength`, `OutOfMemory`.
pub fn decodePublicKeyPem(allocator: std.mem.Allocator, text: []const u8) Error!pem.Pem {
    var block = pem.decode(allocator, text) catch |err| switch (err) {
        error.InvalidEncoding => return error.InvalidEncoding,
        error.OutOfMemory => return error.OutOfMemory,
    };
    errdefer block.deinit(allocator);
    if (!mem.eql(u8, block.label, pem_label_public_key)) return error.InvalidEncoding;
    _ = try decodePublicKeyDer(block.der);
    return block;
}

fn checkSm2Algorithm(alg: der.Element) der.DecodeError!void {
    var r = alg.reader();
    const alg_oid = try r.nextContent(der.tag.oid);
    const curve_oid = try r.nextContent(der.tag.oid);
    try r.finish();
    if (!der.oidEql(alg_oid, oid_ec_public_key)) return error.InvalidEncoding;
    if (!der.oidEql(curve_oid, oid_sm2_curve)) return error.InvalidEncoding;
}
