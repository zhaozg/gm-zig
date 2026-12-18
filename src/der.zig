//! Minimal ASN.1 DER encoder and decoder (ITU-T X.690).
//!
//! Covers what PKCS#8, SubjectPublicKeyInfo, X.509 certificates, CRLs and
//! PKCS#10 requests need: definite lengths, single-byte tags and primitive
//! string types. Indefinite lengths, constructed strings and multi-byte tags
//! are rejected by the decoder.
//!
//! ```zig
//! var b = gmlib.der.Builder.init(allocator);
//! defer b.deinit();
//!
//! const start = b.mark();
//! try b.oid("1.2.156.10197.1.301");
//! try b.octetString("payload");
//! try b.end(start, der.tag.sequence);
//!
//! const encoded = try b.toOwnedSlice();
//! ```
//!
//! Errors: decoding returns `error.InvalidEncoding` for malformed or
//! unexpected input; encoding returns `error.OutOfMemory` only.
//!
//! # Relation to `std.crypto.Certificate`
//!
//! The identifier layout and the X.509 time decoder are taken from
//! `std.crypto.Certificate`: every identifier octet below is built from
//! `std.crypto.Certificate.der.Identifier`, and `parseTime` delegates to
//! `std.crypto.Certificate.parseTime`, so the two agree byte for byte on tags
//! and on the accepted `UTCTime` / `GeneralizedTime` syntax.
//!
//! The reader and the writer are this module's own because std has neither:
//! `std.crypto.Certificate.parse` cannot read SM2 objects (its algorithm table
//! has no SM2-with-SM3 entry) and `std.crypto.Certificate.der.Element.parse`
//! trusts the length octets, so a truncated certificate would index out of
//! bounds. `Reader` adds the DER minimal-length rule and the truncation check.

const std = @import("std");
const mem = std.mem;

/// The standard library's certificate support, used for the DER identifier
/// layout (`std.crypto.Certificate.der`) and the time decoder.
const cert = std.crypto.Certificate;
const cert_der = cert.der;

/// Errors returned by the decoder.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`.
pub const DecodeError = error{
    /// The bytes are not valid DER, or do not have the expected shape.
    InvalidEncoding,
};

/// Identifier octets used by the encoder.
///
/// Every value is a `std.crypto.Certificate.der.Identifier` bit-cast to the
/// octet that goes on the wire, so the tag numbers, the primitive/constructed
/// bit and the class bits come from the standard library rather than from
/// numbers spelled out here.
pub const tag = struct {
    /// `BOOLEAN`
    pub const boolean: u8 = universal(.boolean, .primitive);
    /// `INTEGER`
    pub const integer: u8 = universal(.integer, .primitive);
    /// `BIT STRING`
    pub const bit_string: u8 = universal(.bitstring, .primitive);
    /// `OCTET STRING`
    pub const octet_string: u8 = universal(.octetstring, .primitive);
    /// `NULL`
    pub const null_value: u8 = universal(.null, .primitive);
    /// `OBJECT IDENTIFIER`
    pub const oid: u8 = universal(.object_identifier, .primitive);
    /// `UTF8String` (tag 12 — not named in `std.crypto.Certificate.der.Tag`)
    pub const utf8_string: u8 = universal(unnamed(12), .primitive);
    /// `PrintableString` (tag 19 — not named in `std.crypto.Certificate.der.Tag`)
    pub const printable_string: u8 = universal(unnamed(19), .primitive);
    /// `IA5String` (tag 22 — not named in `std.crypto.Certificate.der.Tag`)
    pub const ia5_string: u8 = universal(unnamed(22), .primitive);
    /// `UTCTime`
    pub const utc_time: u8 = universal(.utc_time, .primitive);
    /// `GeneralizedTime`
    pub const generalized_time: u8 = universal(.generalized_time, .primitive);
    /// `SEQUENCE` (`SEQUENCE OF`)
    pub const sequence: u8 = universal(.sequence, .constructed);
    /// `SET` (`SET OF`)
    pub const set: u8 = universal(.set, .constructed);
    /// Context-specific constructed tag `[n]`, for `n` in 0..30.
    pub fn context(n: u8) u8 {
        return @bitCast(cert_der.Identifier{
            .tag = @fromBackingInt(@as(u5, @truncate(n))),
            .pc = .constructed,
            .class = .context_specific,
        });
    }
    /// Context-specific primitive tag `[n]`, for `n` in 0..30.
    pub fn contextPrimitive(n: u8) u8 {
        return @bitCast(cert_der.Identifier{
            .tag = @fromBackingInt(@as(u5, @truncate(n))),
            .pc = .primitive,
            .class = .context_specific,
        });
    }
};

/// A tag number `std.crypto.Certificate.der.Tag` does not name (the enum is
/// non-exhaustive, so any 5-bit number is representable).
fn unnamed(comptime n: u5) cert_der.Tag {
    return @fromBackingInt(n);
}

/// Identifier octet of a universal-class tag.
fn universal(comptime t: cert_der.Tag, comptime pc: cert_der.PC) u8 {
    return identifier(t, pc, .universal);
}

/// Assemble an identifier octet from std's `Identifier` fields.
fn identifier(comptime t: cert_der.Tag, comptime pc: cert_der.PC, comptime class: cert_der.Class) u8 {
    return @bitCast(cert_der.Identifier{ .tag = t, .pc = pc, .class = class });
}

/// One decoded TLV.
pub const Element = struct {
    /// The complete encoding, tag and length included.
    raw: []const u8,
    /// The content octets.
    content: []const u8,
    /// The identifier octet.
    id: u8,

    /// True when the element is constructed (bit 5 of the identifier set).
    pub fn isConstructed(self: Element) bool {
        return (self.id & 0x20) != 0;
    }

    /// Iterate the children of a constructed element.
    ///
    /// Errors: none — malformed children are reported by `next`, which then
    /// returns `error.InvalidEncoding`.
    pub fn reader(self: Element) Reader {
        return .{ .data = self.content };
    }
};

/// Sequential decoder over a DER buffer.
pub const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    /// Create a reader over `data`.
    pub fn init(data: []const u8) Reader {
        return .{ .data = data };
    }

    /// True when every byte has been consumed.
    pub fn atEnd(self: Reader) bool {
        return self.pos >= self.data.len;
    }

    /// The bytes not yet consumed.
    pub fn rest(self: Reader) []const u8 {
        return self.data[self.pos..];
    }

    /// Read the next TLV, advancing the position.
    ///
    /// Errors: `InvalidEncoding` when the tag or length is malformed or the
    /// content is truncated.
    pub fn next(self: *Reader) DecodeError!Element {
        const element = try self.peek();
        self.pos += element.raw.len;
        return element;
    }

    /// Read the next TLV without advancing.
    ///
    /// Errors: `InvalidEncoding` (see `next`).
    pub fn peek(self: Reader) DecodeError!Element {
        const data = self.data[self.pos..];
        if (data.len < 2) return error.InvalidEncoding;

        const id = data[0];
        if (id & 0x1f == 0x1f) return error.InvalidEncoding; // multi-byte tags unsupported

        var len: usize = 0;
        var header: usize = 2;
        const first = data[1];
        if (first & 0x80 == 0) {
            len = first;
        } else {
            const n = first & 0x7f;
            if (n == 0 or n > @sizeOf(usize)) return error.InvalidEncoding; // indefinite or too long
            if (data.len < 2 + n) return error.InvalidEncoding;
            for (data[2 .. 2 + n]) |b| len = (len << 8) | b;
            // DER requires the minimal length encoding.
            if (len < 0x80) return error.InvalidEncoding;
            if (data[2] == 0) return error.InvalidEncoding;
            header = 2 + n;
        }
        if (data.len < header + len) return error.InvalidEncoding;

        return .{
            .raw = data[0 .. header + len],
            .content = data[header .. header + len],
            .id = id,
        };
    }

    /// Read the next TLV and require a specific identifier octet.
    ///
    /// Errors: `InvalidEncoding` when the element is missing or has another
    /// tag.
    pub fn nextTag(self: *Reader, expected: u8) DecodeError!Element {
        const element = try self.next();
        if (element.id != expected) return error.InvalidEncoding;
        return element;
    }

    /// Read the next TLV, require `expected` and return its content.
    ///
    /// Errors: `InvalidEncoding`.
    pub fn nextContent(self: *Reader, expected: u8) DecodeError![]const u8 {
        return (try self.nextTag(expected)).content;
    }

    /// Require that the buffer is exhausted.
    ///
    /// Errors: `InvalidEncoding` when trailing bytes remain.
    pub fn finish(self: Reader) DecodeError!void {
        if (!self.atEnd()) return error.InvalidEncoding;
    }
};

/// DER writer that builds one buffer and wraps finished sections afterwards.
pub const Builder = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,

    /// Create a builder backed by `allocator`.
    pub fn init(allocator: std.mem.Allocator) Builder {
        return .{ .allocator = allocator };
    }

    /// Release the buffer.
    pub fn deinit(self: *Builder) void {
        self.buf.deinit(self.allocator);
        self.* = .{ .allocator = self.allocator };
    }

    /// Hand the encoded bytes to the caller and reset the builder.
    ///
    /// Errors: `OutOfMemory`.
    pub fn toOwnedSlice(self: *Builder) std.mem.Allocator.Error![]u8 {
        return self.buf.toOwnedSlice(self.allocator);
    }

    /// The bytes written so far.
    pub fn items(self: *const Builder) []const u8 {
        return self.buf.items;
    }

    /// Record a position; `end` wraps everything written since then in a TLV.
    pub fn mark(self: *const Builder) usize {
        return self.buf.items.len;
    }

    /// Wrap the bytes written since `start` in a TLV with identifier `id`.
    ///
    /// Errors: `OutOfMemory`.
    pub fn end(self: *Builder, start: usize, id: u8) std.mem.Allocator.Error!void {
        const content_len = self.buf.items.len - start;
        var header: [10]u8 = undefined;
        const n = encodeHeader(&header, id, content_len);
        try self.buf.insertSlice(self.allocator, start, header[0..n]);
    }

    /// Append a complete TLV.
    ///
    /// Errors: `OutOfMemory`.
    pub fn tlv(self: *Builder, id: u8, content: []const u8) std.mem.Allocator.Error!void {
        try self.appendHeader(id, content.len);
        try self.buf.appendSlice(self.allocator, content);
    }

    /// Append already-encoded DER bytes verbatim.
    ///
    /// Errors: `OutOfMemory`.
    pub fn rawBytes(self: *Builder, bytes: []const u8) std.mem.Allocator.Error!void {
        try self.buf.appendSlice(self.allocator, bytes);
    }

    /// Append a `SEQUENCE` with the given content.
    ///
    /// Errors: `OutOfMemory`.
    pub fn sequence(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.sequence, content);
    }

    /// Append a `SET` with the given content.
    ///
    /// Errors: `OutOfMemory`.
    pub fn set(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.set, content);
    }

    /// Append an `OCTET STRING`.
    ///
    /// Errors: `OutOfMemory`.
    pub fn octetString(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.octet_string, content);
    }

    /// Append a `BIT STRING` with zero unused bits.
    ///
    /// Errors: `OutOfMemory`.
    pub fn bitString(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.appendHeader(tag.bit_string, content.len + 1);
        try self.buf.append(self.allocator, 0);
        try self.buf.appendSlice(self.allocator, content);
    }

    /// Append an `INTEGER` from a big-endian magnitude, adding the leading
    /// zero byte DER requires when the high bit is set.
    ///
    /// Errors: `OutOfMemory`.
    pub fn integer(self: *Builder, magnitude: []const u8) std.mem.Allocator.Error!void {
        var start: usize = 0;
        while (start + 1 < magnitude.len and magnitude[start] == 0) start += 1;
        const value = magnitude[start..];
        const pad: usize = if (value.len > 0 and value[0] & 0x80 != 0) 1 else 0;
        try self.appendHeader(tag.integer, value.len + pad);
        if (pad == 1) try self.buf.append(self.allocator, 0);
        try self.buf.appendSlice(self.allocator, value);
    }

    /// Append an `INTEGER` from an unsigned machine integer.
    ///
    /// Errors: `OutOfMemory`.
    pub fn integerFromU64(self: *Builder, value: u64) std.mem.Allocator.Error!void {
        var bytes: [8]u8 = undefined;
        mem.writeInt(u64, &bytes, value, .big);
        try self.integer(&bytes);
    }

    /// Append `NULL`.
    ///
    /// Errors: `OutOfMemory`.
    pub fn nullValue(self: *Builder) std.mem.Allocator.Error!void {
        try self.tlv(tag.null_value, "");
    }

    /// Append a UTF8String.
    ///
    /// Errors: `OutOfMemory`.
    pub fn utf8String(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.utf8_string, content);
    }

    /// Append a PrintableString.
    ///
    /// Errors: `OutOfMemory`.
    pub fn printableString(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.printable_string, content);
    }

    /// Append a UTCTime (`YYMMDDHHMMSSZ`).
    ///
    /// Errors: `OutOfMemory`.
    pub fn utcTime(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.utc_time, content);
    }

    /// Append a GeneralizedTime (`YYYYMMDDHHMMSSZ`).
    ///
    /// Errors: `OutOfMemory`.
    pub fn generalizedTime(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.generalized_time, content);
    }

    /// Append an `OBJECT IDENTIFIER` from its dotted form, e.g.
    /// `"1.2.156.10197.1.301"`.
    ///
    /// Errors: `OutOfMemory`.
    pub fn oid(self: *Builder, comptime dotted: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.oid, oidContent(dotted));
    }

    /// Append an `OBJECT IDENTIFIER` from already-encoded content octets
    /// (for OIDs only known at run time; `oid` handles the comptime case).
    ///
    /// Errors: `OutOfMemory`.
    pub fn oidRaw(self: *Builder, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.oid, content);
    }

    /// Append `true` (`BOOLEAN` with content `0xFF`).
    ///
    /// Errors: `OutOfMemory`.
    pub fn trueValue(self: *Builder) std.mem.Allocator.Error!void {
        try self.tlv(tag.boolean, &[_]u8{0xff});
    }

    /// Append a context-specific constructed `[n]` wrapper around `content`.
    ///
    /// Errors: `OutOfMemory`.
    pub fn explicit(self: *Builder, n: u8, content: []const u8) std.mem.Allocator.Error!void {
        try self.tlv(tag.context(n), content);
    }

    fn appendHeader(self: *Builder, id: u8, content_len: usize) std.mem.Allocator.Error!void {
        var header: [10]u8 = undefined;
        const n = encodeHeader(&header, id, content_len);
        try self.buf.appendSlice(self.allocator, header[0..n]);
    }
};

/// Encode a TLV header (identifier + definite length) into `out`, returning
/// the number of bytes written.
pub fn encodeHeader(out: *[10]u8, id: u8, content_len: usize) usize {
    out[0] = id;
    if (content_len < 0x80) {
        out[1] = @intCast(content_len);
        return 2;
    }
    var n: usize = 0;
    var v = content_len;
    while (v != 0) : (v >>= 8) n += 1;
    out[1] = 0x80 | @as(u8, @intCast(n));
    var i: usize = 0;
    while (i < n) : (i += 1) {
        out[2 + i] = @truncate(content_len >> @intCast(8 * (n - 1 - i)));
    }
    return 2 + n;
}

/// Encode a dotted OID into DER content octets at compile time.
///
/// `oidContent("1.2.156.10197.1.301")` yields `2a 81 1c cf 55 01 82 2d`.
pub fn oidContent(comptime dotted: []const u8) []const u8 {
    const built = comptime blk: {
        @setEvalBranchQuota(100_000);
        var comps: [16]u64 = @splat(0);
        var count: usize = 0;
        var it = mem.splitScalar(u8, dotted, '.');
        while (it.next()) |part| {
            var v: u64 = 0;
            for (part) |ch| v = v * 10 + (ch - '0');
            comps[count] = v;
            count += 1;
        }
        if (count < 2) @compileError("an OID needs at least two components");

        var buf: [64]u8 = @splat(0);
        var len: usize = 0;
        var i: usize = 0;
        while (i < count) : (i += 1) {
            var v: u64 = comps[i];
            if (i == 0) {
                v = comps[0] * 40 + comps[1];
                i = 1;
            }
            var tmp: [10]u8 = undefined;
            var n: usize = 0;
            tmp[n] = @truncate(v & 0x7f);
            n += 1;
            v >>= 7;
            while (v != 0) {
                tmp[n] = @as(u8, @truncate(v & 0x7f)) | 0x80;
                n += 1;
                v >>= 7;
            }
            while (n > 0) {
                n -= 1;
                buf[len] = tmp[n];
                len += 1;
            }
        }
        break :blk struct {
            const bytes = buf;
            const length = len;
        };
    };
    return built.bytes[0..built.length];
}

/// Compare a decoded OID content against a dotted OID, at compile time.
pub fn oidEql(content: []const u8, comptime dotted: []const u8) bool {
    return mem.eql(u8, content, oidContent(dotted));
}

/// Decode a DER `UTCTime` or `GeneralizedTime` element into a Unix timestamp
/// (seconds since 1970-01-01T00:00:00Z).
///
/// The element's tag selects the time type, and the decoding itself is
/// `std.crypto.Certificate.parseTime` — the same routine the standard
/// library's own certificate checks use. That means `UTCTime` must be exactly
/// `YYMMDDHHMMSSZ` (years 50..99 are 1950..1999, per RFC 5280 §4.1.2.5.1), and
/// `GeneralizedTime` must start with `YYYYMMDDHHMMSS` (fractional seconds are
/// tolerated, as std does).
///
/// Errors: `InvalidEncoding` when the element is not a time element or its
/// content is not a valid time.
pub fn parseTime(element: Element) DecodeError!i64 {
    if (element.content.len > std.math.maxInt(u32)) return error.InvalidEncoding;

    // std reads the content through a `Certificate` buffer; wrap the element's
    // content and point the element at all of it. The identifier octet maps
    // directly onto std's `Identifier`.
    const view: cert = .{ .buffer = element.content, .index = 0 };
    const elem: cert_der.Element = .{
        .identifier = @bitCast(element.id),
        .slice = .{ .start = 0, .end = @intCast(element.content.len) },
    };

    const seconds = cert.parseTime(view, elem) catch return error.InvalidEncoding;
    return std.math.cast(i64, seconds) orelse error.InvalidEncoding;
}

/// Format a Unix timestamp as the DER time string X.509 wants: UTCTime up to
/// 2049, GeneralizedTime from 2050 on (RFC 5280 §4.1.2.5).
///
/// Writes into `buf` (which must be at least 15 bytes) and returns the slice.
pub fn formatTime(buf: *[15]u8, timestamp: i64) []const u8 {
    var days = @divFloor(timestamp, 86400);
    var secs = timestamp - days * 86400;
    if (secs < 0) {
        secs += 86400;
        days -= 1;
    }
    const civil = civilFromDays(days);
    const hour: u32 = @intCast(@divTrunc(secs, 3600));
    const minute: u32 = @intCast(@divTrunc(@mod(secs, 3600), 60));
    const second: u32 = @intCast(@mod(secs, 60));

    if (civil.year >= 1950 and civil.year <= 2049) {
        const yy: u32 = @intCast(@mod(civil.year, 100));
        return std.fmt.bufPrint(buf[0..13], "{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
            yy, civil.month, civil.day, hour, minute, second,
        }) catch unreachable;
    }
    return std.fmt.bufPrint(buf[0..15], "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
        @as(u32, @intCast(civil.year)), civil.month, civil.day, hour, minute, second,
    }) catch unreachable;
}

const Civil = struct { year: i64, month: u32, day: u32 };

fn civilFromDays(days: i64) Civil {
    const z = days + 719468;
    const era = @divFloor(z, 146097);
    const doe = z - era * 146097; // [0, 146096]
    const yoe = @divTrunc(doe - @divTrunc(doe, 1460) + @divTrunc(doe, 36524) - @divTrunc(doe, 146096), 365);
    const y = yoe + era * 400;
    const doy = doe - (365 * yoe + @divTrunc(yoe, 4) - @divTrunc(yoe, 100));
    const mp = @divTrunc(5 * doy + 2, 153);
    const d = doy - @divTrunc(153 * mp + 2, 5) + 1;
    const m = if (mp < 10) mp + 3 else mp - 9;
    return .{
        .year = y + @as(i64, if (m <= 2) 1 else 0),
        .month = @intCast(m),
        .day = @intCast(d),
    };
}

test "DER: oid encoding" {
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x82, 0x2d }, oidContent("1.2.156.10197.1.301"));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x55, 0x04, 0x03 }, oidContent("2.5.4.3"));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 }, oidContent("1.2.840.10045.2.1"));
}

test "DER: reader round-trip" {
    var b = Builder.init(std.testing.allocator);
    defer b.deinit();

    const start = b.mark();
    try b.integerFromU64(0x80);
    try b.octetString("abc");
    try b.nullValue();
    try b.end(start, tag.sequence);

    const der = try b.toOwnedSlice();
    defer std.testing.allocator.free(der);

    var r = Reader.init(der);
    const seq = try r.nextTag(tag.sequence);
    try r.finish();

    var inner = seq.reader();
    const int = try inner.nextTag(tag.integer);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x80 }, int.content);
    try std.testing.expectEqualSlices(u8, "abc", try inner.nextContent(tag.octet_string));
    try std.testing.expectEqual(@as(usize, 0), (try inner.nextTag(tag.null_value)).content.len);
    try inner.finish();
}

test "DER: rejects malformed input" {
    // Truncated
    var trunc = Reader.init(&[_]u8{ 0x30, 0x05, 0x01 });
    try std.testing.expectError(error.InvalidEncoding, trunc.next());
    // Non-minimal length (0x81 0x05 instead of 0x05)
    var nonmin = Reader.init(&[_]u8{ 0x30, 0x81, 0x05, 0, 0, 0, 0, 0 });
    try std.testing.expectError(error.InvalidEncoding, nonmin.next());
    // Indefinite length
    var indef = Reader.init(&[_]u8{ 0x30, 0x80, 0, 0 });
    try std.testing.expectError(error.InvalidEncoding, indef.next());
    // Wrong tag
    var r = Reader.init(&[_]u8{ 0x30, 0x00 });
    try std.testing.expectError(error.InvalidEncoding, r.nextTag(tag.integer));
    // Trailing bytes
    var r2 = Reader.init(&[_]u8{ 0x30, 0x00, 0x05, 0x00 });
    _ = try r2.nextTag(tag.sequence);
    try std.testing.expectError(error.InvalidEncoding, r2.finish());
}

/// Wrap an ASCII time string in the TLV its tag implies and decode it back.
fn timeRoundTrip(timestamp: i64) !void {
    var buf: [15]u8 = undefined;
    const text = formatTime(&buf, timestamp);
    const id = if (text.len == 13) tag.utc_time else tag.generalized_time;

    var b = Builder.init(std.testing.allocator);
    defer b.deinit();
    try b.tlv(id, text);
    const encoded = try b.toOwnedSlice();
    defer std.testing.allocator.free(encoded);

    var r = Reader.init(encoded);
    try std.testing.expectEqual(timestamp, try parseTime(try r.next()));
}

test "DER: time round-trip" {
    var buf: [15]u8 = undefined;
    try std.testing.expectEqualStrings("261218120000Z", formatTime(&buf, 1797_595_200));
    try timeRoundTrip(1797_595_200);
    try std.testing.expectEqualStrings("20500101000000Z", formatTime(&buf, 2_524_608_000)); // 2050-01-01
    try timeRoundTrip(2_524_608_000);
    try timeRoundTrip(0);

    // The tag decides which time type is decoded, as in std.
    var utc = Reader.init(&[_]u8{ tag.utc_time, 13 } ++ "261218120000Z".*);
    try std.testing.expectEqual(@as(i64, 1797_595_200), try parseTime(try utc.next()));
    // A UTCTime content in a GeneralizedTime element is too short for std.
    var gen = Reader.init(&[_]u8{ tag.generalized_time, 13 } ++ "261218120000Z".*);
    try std.testing.expectError(error.InvalidEncoding, parseTime(try gen.next()));
    // Not a time tag at all.
    var wrong = Reader.init(&[_]u8{ tag.octet_string, 13 } ++ "261218120000Z".*);
    try std.testing.expectError(error.InvalidEncoding, parseTime(try wrong.next()));
    // Garbage content.
    var bad = Reader.init(&[_]u8{ tag.utc_time, 10 } ++ "not a time".*);
    try std.testing.expectError(error.InvalidEncoding, parseTime(try bad.next()));
}
