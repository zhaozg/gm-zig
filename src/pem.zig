//! PEM encoding and decoding (RFC 7468).
//!
//! Base64 wrapped at 64 columns between `-----BEGIN <label>-----` and
//! `-----END <label>-----`, the format OpenSSL and GmSSL use for keys,
//! certificates, CRLs and certificate requests.
//!
//! ```zig
//! const pem_text = try gmlib.pem.encode(allocator, "PUBLIC KEY", der_bytes);
//! defer allocator.free(pem_text);
//!
//! var decoded = try gmlib.pem.decode(allocator, pem_text);
//! defer decoded.deinit(allocator);
//! // decoded.label == "PUBLIC KEY", decoded.der == der_bytes
//! ```
//!
//! Errors: `InvalidEncoding` for malformed PEM or base64, `OutOfMemory`.

const std = @import("std");
const mem = std.mem;

/// Errors returned by this module.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`.
pub const Error = error{
    /// The text is not valid PEM or its base64 body is malformed.
    InvalidEncoding,
    /// Allocation failed.
    OutOfMemory,
};

/// Column at which PEM bodies are wrapped.
pub const line_length = 64;

/// A decoded PEM object: its label and DER bytes, both owned by the caller.
pub const Pem = struct {
    /// The label between `BEGIN` and the dashes, e.g. `"PRIVATE KEY"`.
    label: []u8,
    /// The decoded body.
    der: []u8,

    /// Free both buffers.
    pub fn deinit(self: *Pem, allocator: std.mem.Allocator) void {
        allocator.free(self.label);
        allocator.free(self.der);
        self.* = undefined;
    }
};

/// Wrap `der` in a PEM block with the given `label`.
///
/// Errors: `OutOfMemory`.
pub fn encode(allocator: std.mem.Allocator, label: []const u8, der: []const u8) Error![]u8 {
    const b64_len = std.base64.standard.Encoder.calcSize(der.len);
    const lines = (b64_len + line_length - 1) / line_length;
    const total = "-----BEGIN -----\n".len + label.len +
        b64_len + lines + // one newline per base64 line
        "-----END -----\n".len + label.len;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, total);

    try out.appendSlice(allocator, "-----BEGIN ");
    try out.appendSlice(allocator, label);
    try out.appendSlice(allocator, "-----\n");

    const b64 = try allocator.alloc(u8, b64_len);
    defer allocator.free(b64);
    const encoded = std.base64.standard.Encoder.encode(b64, der);

    var i: usize = 0;
    while (i < encoded.len) : (i += line_length) {
        const end = @min(i + line_length, encoded.len);
        try out.appendSlice(allocator, encoded[i..end]);
        try out.append(allocator, '\n');
    }

    try out.appendSlice(allocator, "-----END ");
    try out.appendSlice(allocator, label);
    try out.appendSlice(allocator, "-----\n");

    return out.toOwnedSlice(allocator);
}

/// Parse the first PEM block in `text`.
///
/// Surrounding text (for example the comments OpenSSL puts in some files) is
/// ignored; the label of the `END` line must match the `BEGIN` line.
///
/// Errors: `InvalidEncoding` when no complete block is found or the body is
/// not valid base64, `OutOfMemory`.
pub fn decode(allocator: std.mem.Allocator, text: []const u8) Error!Pem {
    const begin_marker = "-----BEGIN ";
    const begin = mem.indexOf(u8, text, begin_marker) orelse return error.InvalidEncoding;
    const label_start = begin + begin_marker.len;
    const label_end = mem.indexOfPos(u8, text, label_start, "-----") orelse return error.InvalidEncoding;
    const label = text[label_start..label_end];

    const body_start = label_end + "-----\n".len;
    if (body_start > text.len) return error.InvalidEncoding;

    const end_marker = "-----END ";
    const end_pos = mem.indexOfPos(u8, text, body_start, end_marker) orelse return error.InvalidEncoding;
    const end_label_start = end_pos + end_marker.len;
    const end_label_end = mem.indexOfPos(u8, text, end_label_start, "-----") orelse return error.InvalidEncoding;
    const end_label = text[end_label_start..end_label_end];
    if (!mem.eql(u8, label, end_label)) return error.InvalidEncoding;

    // Strip the whitespace RFC 7468 allows inside the body.
    var cleaned: std.ArrayList(u8) = .empty;
    defer cleaned.deinit(allocator);
    for (text[body_start..end_pos]) |ch| {
        switch (ch) {
            ' ', '\t', '\r', '\n' => {},
            else => try cleaned.append(allocator, ch),
        }
    }

    const der_len = std.base64.standard.Decoder.calcSizeForSlice(cleaned.items) catch return error.InvalidEncoding;
    const der = try allocator.alloc(u8, der_len);
    errdefer allocator.free(der);
    std.base64.standard.Decoder.decode(der, cleaned.items) catch return error.InvalidEncoding;

    const label_copy = try allocator.dupe(u8, label);
    return .{ .label = label_copy, .der = der };
}

test "PEM: round-trip" {
    const allocator = std.testing.allocator;
    var der: [64]u8 = undefined;
    for (&der, 0..) |*b, i| b.* = @truncate(i * 37 + 1);

    const text = try encode(allocator, "TEST OBJECT", &der);
    defer allocator.free(text);

    try std.testing.expect(mem.startsWith(u8, text, "-----BEGIN TEST OBJECT-----\n"));
    try std.testing.expect(mem.endsWith(u8, text, "-----END TEST OBJECT-----\n"));

    var decoded = try decode(allocator, text);
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("TEST OBJECT", decoded.label);
    try std.testing.expectEqualSlices(u8, &der, decoded.der);
}

test "PEM: rejects malformed input" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidEncoding, decode(allocator, "no pem here"));
    try std.testing.expectError(error.InvalidEncoding, decode(allocator, "-----BEGIN X-----\nAAAA\n-----END Y-----\n"));
    try std.testing.expectError(error.InvalidEncoding, decode(allocator, "-----BEGIN X-----\n!!!!\n-----END X-----\n"));
}
