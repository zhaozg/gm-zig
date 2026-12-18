//! SM9 interoperability helper for the GmSSL command line tool.
//!
//! Run through `scripts/sm9_gmssl_interop.sh`, or directly:
//!
//! ```sh
//! # verify a GmSSL signature with this library
//! zig run scripts/sm9_gmssl_interop.zig --dep gmlib -Mgmlib=src/root.zig \
//!     -- verify <mpk.pem> <sig.der> <id> <message-file>
//!
//! # produce a master public key PEM and a signature GmSSL can verify
//! zig run scripts/sm9_gmssl_interop.zig --dep gmlib -Mgmlib=src/root.zig \
//!     -- sign <master-secret-hex> <id> <message-file> <mpk-out.pem> <sig-out.der>
//! ```
//!
//! GmSSL's SM9 encodings (a plain `SEQUENCE { OCTET STRING h, BIT STRING S }`
//! for signatures and `04 ‖ x ‖ y` for points) are converted here so the
//! library itself only has to know the standard types.

const std = @import("std");
const gmlib = @import("gmlib");
const bn = gmlib.sm9.bn;
const standard = gmlib.sm9.standard;
const der = gmlib.der;
const pem = gmlib.pem;
const sm3 = gmlib.sm3;

const mpk_pem_label = "SM9 SIGN MASTER PUBLIC KEY";

fn f256(bytes: []const u8) bn.Fp {
    return std.mem.readInt(bn.Fp, bytes[0..32], .big);
}

fn masterPublicFromBytes(bytes: []const u8) !bn.G2 {
    if (bytes.len != 129 or bytes[0] != 0x04) return error.InvalidEncoding;
    const body = bytes[1..];
    const g2 = bn.G2{
        .x = .{ .c1 = f256(body[0..32]), .c0 = f256(body[32..64]) },
        .y = .{ .c1 = f256(body[64..96]), .c0 = f256(body[96..128]) },
    };
    if (!bn.g2OnCurve(g2)) return error.InvalidEncoding;
    return g2;
}

fn masterPublicToBytes(g2: bn.G2) [129]u8 {
    var out: [129]u8 = undefined;
    out[0] = 0x04;
    std.mem.writeInt(bn.Fp, out[1..33], g2.x.c1, .big);
    std.mem.writeInt(bn.Fp, out[33..65], g2.x.c0, .big);
    std.mem.writeInt(bn.Fp, out[65..97], g2.y.c1, .big);
    std.mem.writeInt(bn.Fp, out[97..129], g2.y.c0, .big);
    return out;
}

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
    return .{ .h = h[0..32].*, .S = .{ .x = f256(bits[2..34]), .y = f256(bits[34..66]) } };
}

fn signatureToGmsslDer(allocator: std.mem.Allocator, sig: standard.Signature) ![]u8 {
    var point: [65]u8 = undefined;
    point[0] = 0x04;
    std.mem.writeInt(bn.Fp, point[1..33], sig.S.x, .big);
    std.mem.writeInt(bn.Fp, point[33..65], sig.S.y, .big);

    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    try b.octetString(&sig.h);
    try b.bitString(&point);
    try b.end(start, der.tag.sequence);
    return b.toOwnedSlice();
}

fn masterPublicPem(allocator: std.mem.Allocator, g2: bn.G2) ![]u8 {
    const point = masterPublicToBytes(g2);
    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    try b.bitString(&point);
    try b.end(start, der.tag.sequence);
    const der_bytes = try b.toOwnedSlice();
    defer allocator.free(der_bytes);
    return pem.encode(allocator, mpk_pem_label, der_bytes);
}

fn masterPublicFromPem(allocator: std.mem.Allocator, text: []const u8) !bn.G2 {
    var block = try pem.decode(allocator, text);
    defer block.deinit(allocator);
    var r = der.Reader.init(block.der);
    const seq = try r.nextTag(der.tag.sequence);
    try r.finish();
    var f = seq.reader();
    const bits = try f.nextContent(der.tag.bit_string);
    if (bits.len != 130 or bits[0] != 0) return error.InvalidEncoding;
    return masterPublicFromBytes(bits[1..]);
}

fn readFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .unlimited);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var it = init.minimal.args.iterate();
    _ = it.next(); // argv[0]
    const cmd = it.next() orelse return usage();

    if (std.mem.eql(u8, cmd, "verify")) {
        const mpk_path = it.next() orelse return usage();
        const sig_path = it.next() orelse return usage();
        const id = it.next() orelse return usage();
        const msg_path = it.next() orelse return usage();

        const mpk_pem = try readFile(io, allocator, mpk_path);
        defer allocator.free(mpk_pem);
        const sig_der = try readFile(io, allocator, sig_path);
        defer allocator.free(sig_der);
        const message = try readFile(io, allocator, msg_path);
        defer allocator.free(message);

        const mpk = try masterPublicFromPem(allocator, mpk_pem);
        const sig = try signatureFromGmsslDer(sig_der);
        const ok = try standard.verify(allocator, message, sig, id, mpk);
        std.debug.print("gm-zig verification of the GmSSL signature: {s}\n", .{if (ok) "OK" else "FAILED"});
        if (!ok) std.process.exit(1);
        return;
    }

    if (std.mem.eql(u8, cmd, "sign")) {
        const secret_hex = it.next() orelse return usage();
        const id = it.next() orelse return usage();
        const msg_path = it.next() orelse return usage();
        const mpk_out = it.next() orelse return usage();
        const sig_out = it.next() orelse return usage();

        const ks = std.fmt.parseInt(bn.Fp, secret_hex, 16) catch return usage();
        const message = try readFile(io, allocator, msg_path);
        defer allocator.free(message);

        const master = standard.signMaster(ks);
        const user_key = try standard.signUserKey(allocator, master, id);

        // Deterministic-enough nonce: derived from the master secret and the
        // message hash, so re-running the script reproduces the same output.
        const msg_hash = sm3.hash(message);
        const nonce = sm3.hash(&([_]u8{0x5a} ++ msg_hash));
        const r = (f256(&nonce) % (bn.N - 1)) + 1;

        const sig = try standard.sign(allocator, message, user_key, master.public_key, r);

        const mpk_pem = try masterPublicPem(allocator, master.public_key);
        defer allocator.free(mpk_pem);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = mpk_out, .data = mpk_pem });
        const sig_der = try signatureToGmsslDer(allocator, sig);
        defer allocator.free(sig_der);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = sig_out, .data = sig_der });
        std.debug.print("wrote {s} and {s}\n", .{ mpk_out, sig_out });
        return;
    }

    return usage();
}

fn usage() error{InvalidArguments} {
    std.debug.print(
        \\usage:
        \\  sm9_gmssl_interop verify <mpk.pem> <sig.der> <id> <message-file>
        \\  sm9_gmssl_interop sign <master-secret-hex> <id> <message-file> <mpk-out.pem> <sig-out.der>
        \\
    , .{});
    return error.InvalidArguments;
}
