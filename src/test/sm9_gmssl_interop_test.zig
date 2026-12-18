//! SM9 cross-validation against GmSSL 3.3.0-dev and batch verification tests.
//!
//! The fixtures in `src/test/data/` were produced by the GmSSL command line
//! tool:
//!
//! ```sh
//! gmssl sm9setup -alg sm9sign -pass 123456 -out sm9_msk.pem -pubout sm9_mpk.pem
//! gmssl sm9keygen -alg sm9sign -in sm9_msk.pem -inpass 123456 \
//!     -id Alice -out sm9_user.pem -outpass 123456
//! printf 'message to be signed' | gmssl sm9sign -key sm9_user.pem -pass 123456 -out sm9.sig
//! ```
//!
//! - `sm9_gmssl_mpk.bin` — the 129-byte master public key `04 ‖ x(c1,c0) ‖
//!   y(c1,c0)` from the `BIT STRING` of `sm9_mpk.pem`.
//! - `sm9_gmssl_sig.der` — GmSSL's signature encoding
//!   `SEQUENCE { h OCTET STRING, S BIT STRING }` with `S = 04 ‖ x ‖ y`.
//!
//! Verifying that signature here proves our pairing, H1/H2 and signature
//! equation agree with GmSSL's implementation.

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const bn = @import("../sm9/bn.zig");
const standard = @import("../sm9/standard.zig");
const der = @import("../der.zig");

const gmssl_mpk = @embedFile("data/sm9_gmssl_mpk.bin");
const gmssl_sig = @embedFile("data/sm9_gmssl_sig.der");

fn f256(bytes: []const u8) bn.Fp {
    return mem.readInt(bn.Fp, bytes[0..32], .big);
}

/// Master public key from GmSSL's `04 ‖ x(c1,c0) ‖ y(c1,c0)` encoding.
fn masterPublicFromGmsslBytes(bytes: []const u8) !bn.G2 {
    if (bytes.len != 129 or bytes[0] != 0x04) return error.InvalidEncoding;
    const body = bytes[1..];
    const g2 = bn.G2{
        .x = .{ .c1 = f256(body[0..32]), .c0 = f256(body[32..64]) },
        .y = .{ .c1 = f256(body[64..96]), .c0 = f256(body[96..128]) },
    };
    if (!bn.g2OnCurve(g2)) return error.InvalidEncoding;
    return g2;
}

/// Signature from GmSSL's `SEQUENCE { OCTET STRING h, BIT STRING S }`.
fn signatureFromGmsslDer(bytes: []const u8) !standard.Signature {
    var r = der.Reader.init(bytes);
    const seq = try r.nextTag(der.tag.sequence);
    try r.finish();

    var f = seq.reader();
    const h = try f.nextContent(der.tag.octet_string);
    const bits = try f.nextContent(der.tag.bit_string);
    try f.finish();

    if (h.len != 32) return error.InvalidLength;
    if (bits.len != 66 or bits[0] != 0 or bits[1] != 0x04) return error.InvalidEncoding;

    return .{
        .h = h[0..32].*,
        .S = .{ .x = f256(bits[2..34]), .y = f256(bits[34..66]) },
    };
}

test "SM9: verify a signature produced by the GmSSL CLI" {
    const allocator = testing.allocator;
    const mpk = try masterPublicFromGmsslBytes(gmssl_mpk);
    const sig = try signatureFromGmsslDer(gmssl_sig);

    try testing.expect(bn.g1OnCurve(sig.S));
    try testing.expect(try standard.verify(allocator, "message to be signed", sig, "Alice", mpk));

    // A different identity, message or signature must fail.
    try testing.expect(!try standard.verify(allocator, "message to be signed", sig, "Bob", mpk));
    try testing.expect(!try standard.verify(allocator, "message to be signed!", sig, "Alice", mpk));

    var bad_h = sig;
    bad_h.h[0] ^= 0x01;
    try testing.expect(!try standard.verify(allocator, "message to be signed", bad_h, "Alice", mpk));
}

test "SM9: batch verification agrees with one-by-one verification" {
    const allocator = testing.allocator;
    const master = standard.signMaster(0x1234_5678_9abc_def1);
    const id = "batch@example.com";

    const user_key = try standard.signUserKey(allocator, master, id);
    const messages = [_][]const u8{ "first message", "second message", "", "fourth message" };

    var signatures: [messages.len]standard.Signature = undefined;
    for (messages, 0..) |msg, i| {
        signatures[i] = try standard.sign(allocator, msg, user_key, master.public_key, @as(bn.Fp, 0x2000 + i * 7 + 1));
    }

    var items: [messages.len]standard.VerifyItem = undefined;
    for (messages, 0..) |msg, i| {
        items[i] = .{ .message = msg, .signature = signatures[i], .id = id };
    }

    const results = try standard.verifyBatch(allocator, &items, master.public_key);
    defer allocator.free(results);
    for (results) |ok| try testing.expect(ok);

    // Corrupt one signature: only that item must turn false.
    items[2].signature.h[0] ^= 0x01;
    const results2 = try standard.verifyBatch(allocator, &items, master.public_key);
    defer allocator.free(results2);
    try testing.expect(results2[0]);
    try testing.expect(results2[1]);
    try testing.expect(!results2[2]);
    try testing.expect(results2[3]);

    for (items, results2) |item, expected| {
        const single = try standard.verify(allocator, item.message, item.signature, item.id, master.public_key);
        try testing.expectEqual(expected, single);
    }
}

test "SM9: batch verification edge cases" {
    const allocator = testing.allocator;

    // Empty batch: empty result, no pairing work.
    const empty = try standard.verifyBatch(allocator, &.{}, bn.G2{ .x = bn.f2Zero(), .y = bn.f2Zero() });
    defer allocator.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);

    const master = standard.signMaster(0x42);
    var items = [_]standard.VerifyItem{
        .{ .message = "x", .signature = .{ .h = @splat(0), .S = .{ .x = 1, .y = 1 } }, .id = "" },
    };
    try testing.expectError(error.InvalidIdentity, standard.verifyBatch(allocator, &items, master.public_key));

    // A structurally invalid signature (h = 0, point off the curve) is `false`.
    items[0].id = "id";
    const results = try standard.verifyBatch(allocator, &items, master.public_key);
    defer allocator.free(results);
    try testing.expect(!results[0]);
}
