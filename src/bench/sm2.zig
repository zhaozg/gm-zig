const std = @import("std");
const root = @import("../root.zig");
const sm2 = root.sm2;
const SM3 = root.sm3.SM3;

var bench_threaded: std.Io.Threaded = .init_single_threaded;

fn getIo() std.Io {
    return bench_threaded.io();
}

const small_msg = "Hello SM2!";
const med_msg = "This is a medium length message for SM2 testing that contains multiple words and sentences to provide a realistic benchmark scenario.";

/// User ID the benchmark key signs under; `Z_A` (and so the digest) depends on
/// it.
const user_id = "benchmark@test.com";

/// Options for the sign/verify benchmarks: the 32-byte digest is precomputed,
/// so they time the curve arithmetic only — the same quantity the GmSSL
/// harness measures (`sm2_do_sign(&key, dgst, &sig)` with a fixed `dgst`).
/// Turning a message into that digest is timed separately by
/// `benchSm2DigestSmall` / `benchSm2DigestMedium`.
const digest_options = sm2.signature.SignatureOptions{
    .user_id = user_id,
    .hash_type = .precomputed,
};

var key_cache: ?sm2.KeyPair = null;
var digest_small: ?[32]u8 = null;
var digest_med: ?[32]u8 = null;
var sig_small: ?sm2.signature.Signature = null;
var sig_med: ?sm2.signature.Signature = null;
var ct_small: ?sm2.encryption.Ciphertext = null;
var ct_med: ?sm2.encryption.Ciphertext = null;

fn key() *sm2.KeyPair {
    if (key_cache == null) key_cache = sm2.kp.generateKeyPair(getIo()) catch unreachable;
    return &key_cache.?;
}

/// `e = SM3(Z_A || M)` with `Z_A = SM3(ENTL_A || ID_A || a || b || x_G || y_G ||
/// x_A || y_A)`: the same computation `signature.sign` / `signature.verify`
/// perform in `.sm3` mode (see `src/sm2/signature.zig`).
fn messageDigest(message: []const u8) [32]u8 {
    const pub_coords = key().public_key.affineCoordinates();
    const za = sm2.utils.computeUserHash(
        user_id,
        pub_coords.x.toBytes(.big),
        pub_coords.y.toBytes(.big),
    );
    var hasher = SM3.init(.{});
    hasher.update(&za);
    hasher.update(message);
    return hasher.finalResult();
}

fn digestSmall() *const [32]u8 {
    if (digest_small == null) digest_small = messageDigest(small_msg);
    return &digest_small.?;
}

fn digestMedium() *const [32]u8 {
    if (digest_med == null) digest_med = messageDigest(med_msg);
    return &digest_med.?;
}

fn signatureSmall() *sm2.signature.Signature {
    if (sig_small == null) {
        const kp = key();
        sig_small = sm2.signature.sign(getIo(), digestSmall(), kp.private_key, kp.public_key, digest_options) catch unreachable;
    }
    return &sig_small.?;
}

fn signatureMedium() *sm2.signature.Signature {
    if (sig_med == null) {
        const kp = key();
        sig_med = sm2.signature.sign(getIo(), digestMedium(), kp.private_key, kp.public_key, digest_options) catch unreachable;
    }
    return &sig_med.?;
}

fn ciphertextSmall(allocator: std.mem.Allocator) *sm2.encryption.Ciphertext {
    if (ct_small == null) {
        ct_small = sm2.encryption.encrypt(getIo(), allocator, small_msg, key().public_key, .c1c3c2) catch unreachable;
    }
    return &ct_small.?;
}

fn ciphertextMedium(allocator: std.mem.Allocator) *sm2.encryption.Ciphertext {
    if (ct_med == null) {
        ct_med = sm2.encryption.encrypt(getIo(), allocator, med_msg, key().public_key, .c1c3c2) catch unreachable;
    }
    return &ct_med.?;
}

/// SM2 key generation benchmark
pub fn benchSm2KeyGen(allocator: std.mem.Allocator) void {
    _ = sm2.kp.generateKeyPair(getIo()) catch return;
    _ = allocator;
}

/// SM2 signature benchmark, precomputed digest of the small message
pub fn benchSm2SignSmall(allocator: std.mem.Allocator) void {
    const kp = key();
    _ = sm2.signature.sign(getIo(), digestSmall(), kp.private_key, kp.public_key, digest_options) catch return;
    _ = allocator;
}

/// SM2 signature benchmark, precomputed digest of the medium message
pub fn benchSm2SignMedium(allocator: std.mem.Allocator) void {
    const kp = key();
    _ = sm2.signature.sign(getIo(), digestMedium(), kp.private_key, kp.public_key, digest_options) catch return;
    _ = allocator;
}

var signer_cache: ?sm2.signature.Signer = null;

fn signer() *sm2.signature.Signer {
    if (signer_cache == null) signer_cache = sm2.signature.Signer.init(key().private_key) catch unreachable;
    return &signer_cache.?;
}

/// SM2 signature benchmark through a `Signer`, which caches `(1 + d)^-1 mod n`
/// instead of inverting it per signature; precomputed digest of the small
/// message, so the difference to `SM2 sign small` is exactly that inversion.
pub fn benchSm2SignCached(allocator: std.mem.Allocator) void {
    _ = signer().sign(getIo(), digestSmall(), key().public_key, digest_options) catch return;
    _ = allocator;
}

/// SM2 verification benchmark, precomputed digest of the small message
pub fn benchSm2VerifySmall(allocator: std.mem.Allocator) void {
    _ = sm2.signature.verify(digestSmall(), signatureSmall().*, key().public_key, digest_options) catch false;
    _ = allocator;
}

/// SM2 verification benchmark, precomputed digest of the medium message
pub fn benchSm2VerifyMedium(allocator: std.mem.Allocator) void {
    _ = sm2.signature.verify(digestMedium(), signatureMedium().*, key().public_key, digest_options) catch false;
    _ = allocator;
}

/// SM2 message → digest benchmark (small message): `Z_A` and
/// `e = SM3(Z_A || M)`, the hashing the sign/verify benchmarks leave out.
pub fn benchSm2DigestSmall(allocator: std.mem.Allocator) void {
    std.mem.doNotOptimizeAway(messageDigest(small_msg));
    _ = allocator;
}

/// SM2 message → digest benchmark (medium message)
pub fn benchSm2DigestMedium(allocator: std.mem.Allocator) void {
    std.mem.doNotOptimizeAway(messageDigest(med_msg));
    _ = allocator;
}

/// SM2 encryption benchmark (small message)
pub fn benchSm2EncryptSmall(allocator: std.mem.Allocator) void {
    const ct = sm2.encryption.encrypt(getIo(), allocator, small_msg, key().public_key, .c1c3c2) catch return;
    ct.deinit(allocator);
}

/// SM2 encryption benchmark (medium message)
pub fn benchSm2EncryptMedium(allocator: std.mem.Allocator) void {
    const ct = sm2.encryption.encrypt(getIo(), allocator, med_msg, key().public_key, .c1c3c2) catch return;
    ct.deinit(allocator);
}

/// SM2 decryption benchmark (small message)
pub fn benchSm2DecryptSmall(allocator: std.mem.Allocator) void {
    const pt = sm2.encryption.decrypt(allocator, ciphertextSmall(allocator).*, key().private_key) catch return;
    // Decrypted plaintext is sensitive: wipe it before returning it to the
    // allocator.
    root.secure.zero(pt);
    allocator.free(pt);
}

/// SM2 decryption benchmark (medium message)
pub fn benchSm2DecryptMedium(allocator: std.mem.Allocator) void {
    const pt = sm2.encryption.decrypt(allocator, ciphertextMedium(allocator).*, key().private_key) catch return;
    root.secure.zero(pt);
    allocator.free(pt);
}
