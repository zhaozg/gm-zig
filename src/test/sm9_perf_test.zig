//! SM9 performance guard tests.
//!
//! The pairing-based operations are the slowest thing in the library, so a
//! regression that makes them pathological (an accidental `pow` in a loop, a
//! lost precomputation table, a debug print, ...) would otherwise only show up
//! as a slow test run. Each test measures one operation and asserts a generous
//! upper bound: the limits are far above what a Debug build needs on any
//! supported machine, so they only catch order-of-magnitude regressions while
//! staying flake-free on shared CI runners.
//!
//! Measured on a 2023 laptop (Zig 0.17.1, Debug): pairing ~0.09 s,
//! `signUserKey` ~5 ms (the comb-table scalar multiplication), sign ~0.14 s,
//! verify ~0.24 s, encrypt ~0.13 s, decrypt ~0.09 s. ReleaseFast is roughly
//! 10x faster. The limits below are 10-20x the Debug numbers, i.e. they catch
//! a lost precomputation table or an accidental extra pairing, not noise.

const std = @import("std");
const testing = std.testing;
const sm9 = @import("../sm9.zig");
const standard = @import("../sm9/standard.zig");
const bn = sm9.bn;
const secure = @import("../secure.zig");

/// Generous per-operation limits (nanoseconds), see the file comment.
const limits = struct {
    /// One R-ate pairing.
    const pairing_ns: i96 = 2000 * std.time.ns_per_ms;
    /// Key extraction (`signUserKey` / `encryptUserKey`).
    const key_extract_ns: i96 = 2000 * std.time.ns_per_ms;
    /// SM9 signature / encryption (one scalar multiplication + hashing).
    const sign_ns: i96 = 3000 * std.time.ns_per_ms;
    /// SM9 verification / decryption (two pairings or one pairing + KDF).
    const verify_ns: i96 = 5000 * std.time.ns_per_ms;
};

fn now() i96 {
    return std.Io.Clock.now(.awake, testing.io).nanoseconds;
}

/// Time `op`, assert it finished within `limit_ns`, and report the duration on
/// failure so the regression is visible in the CI log.
fn expectFasterThan(comptime label: []const u8, limit_ns: i96, elapsed_ns: i96) !void {
    if (elapsed_ns > limit_ns) {
        std.debug.print("sm9_perf_test: {s} took {d:.3} ms (limit {d:.1} ms)\n", .{
            label,
            @as(f64, @floatFromInt(elapsed_ns)) / 1e6,
            @as(f64, @floatFromInt(limit_ns)) / 1e6,
        });
    }
    try testing.expect(elapsed_ns <= limit_ns);
}

test "perf: SM9 pairing completes within the guard" {
    const start = now();
    const gt = sm9.pairing.pairing(bn.P1, bn.P2);
    const elapsed = now() - start;

    // Use the result so the call cannot be optimised away.
    try testing.expect(!bn.f12Eq(gt, bn.f12Zero()));
    try expectFasterThan("pairing(P1, P2)", limits.pairing_ns, elapsed);
}

test "perf: SM9 key extraction completes within the guard" {
    const allocator = testing.allocator;
    const sign_master = standard.signMaster(0x1234);
    const encrypt_master = standard.encryptMaster(0x5678);

    const start = now();
    _ = try standard.signUserKey(allocator, sign_master, "perf@example.com");
    const elapsed_sign = now() - start;
    try expectFasterThan("signUserKey", limits.key_extract_ns, elapsed_sign);

    const start2 = now();
    _ = try standard.encryptUserKey(allocator, encrypt_master, "perf@example.com");
    const elapsed_enc = now() - start2;
    try expectFasterThan("encryptUserKey", limits.key_extract_ns, elapsed_enc);
}

test "perf: SM9 sign/verify completes within the guard" {
    const allocator = testing.allocator;
    const master = standard.signMaster(0x1234);
    const user_key = try standard.signUserKey(allocator, master, "perf@example.com");
    const message = "performance guard message";

    const start_sign = now();
    const sig = try standard.sign(allocator, message, user_key, master.public_key, 0x42);
    const elapsed_sign = now() - start_sign;
    try expectFasterThan("sign", limits.sign_ns, elapsed_sign);

    const start_verify = now();
    const ok = try standard.verify(allocator, message, sig, "perf@example.com", master.public_key);
    const elapsed_verify = now() - start_verify;
    try testing.expect(ok);
    try expectFasterThan("verify", limits.verify_ns, elapsed_verify);
}

test "perf: SM9 encrypt/decrypt completes within the guard" {
    const allocator = testing.allocator;
    const master = standard.encryptMaster(0x5678);
    const user_key = try standard.encryptUserKey(allocator, master, "perf@example.com");
    const message = "performance guard message";

    const start_enc = now();
    const ct = try standard.encrypt(allocator, message, "perf@example.com", master.public_key, 0x43);
    const elapsed_enc = now() - start_enc;
    defer ct.deinit();
    try expectFasterThan("encrypt", limits.sign_ns, elapsed_enc);

    const start_dec = now();
    const pt = try standard.decrypt(allocator, ct, "perf@example.com", user_key);
    const elapsed_dec = now() - start_dec;
    defer {
        secure.zero(pt);
        allocator.free(pt);
    }
    try testing.expectEqualStrings(message, pt);
    try expectFasterThan("decrypt", limits.verify_ns, elapsed_dec);
}
