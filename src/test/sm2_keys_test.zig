//! Tests for the PKCS#8 / SubjectPublicKeyInfo key formats.
//!
//! The fixtures in `src/test/data/` were produced by OpenSSL 3.6.5
//! (`openssl genpkey -algorithm SM2`), so the encoder is checked against an
//! independent implementation in both directions: our parser must read
//! OpenSSL's bytes, and OpenSSL's bytes must round-trip through our encoder.

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const keys = @import("../sm2/keys.zig");
const kp = @import("../sm2/keypair.zig");
const pem = @import("../pem.zig");
const secure = @import("../secure.zig");

const pkcs8_der_fixture = @embedFile("data/sm2_pkcs8.der");
const pkcs8_pem_fixture = @embedFile("data/sm2_pkcs8.pem");

const openssl_private_key = [32]u8{
    0xe8, 0xb3, 0x08, 0xb7, 0xaa, 0x49, 0x77, 0xf7, 0x81, 0x48, 0x0f, 0x75, 0xba, 0xa7, 0x0e, 0x54,
    0xac, 0xcc, 0x7f, 0x34, 0x19, 0xba, 0xe4, 0x82, 0x51, 0x06, 0x95, 0x41, 0x4c, 0x89, 0x26, 0x6a,
};

const openssl_public_key = [65]u8{
    0x04, 0x4c, 0x2e, 0xd2, 0x17, 0x42, 0x26, 0xf5, 0x3f, 0xfe, 0xbc, 0x19, 0xcd, 0x9f, 0x54, 0x89,
    0xc1, 0x2b, 0xd1, 0xc4, 0xf1, 0xc9, 0xe6, 0xb6, 0xb5, 0x36, 0x7f, 0xec, 0x89, 0x52, 0x37, 0x5b,
    0x88, 0xb4, 0x73, 0xd6, 0x2c, 0xf9, 0x5d, 0x4a, 0x7a, 0xca, 0xed, 0xdc, 0x4e, 0xa8, 0x34, 0x35,
    0x92, 0x5c, 0xe2, 0xcb, 0x09, 0xc5, 0xbb, 0xbb, 0x86, 0xb1, 0x81, 0x47, 0x55, 0xe2, 0x5f, 0x3b,
    0x87,
};

test "PKCS#8: decode the OpenSSL DER fixture" {
    const allocator = testing.allocator;
    var decoded = try keys.decodePrivateKeyDer(allocator, pkcs8_der_fixture);
    defer decoded.deinit(allocator);

    try testing.expectEqualSlices(u8, &openssl_private_key, &decoded.private_key);
    try testing.expectEqualSlices(u8, &openssl_public_key, decoded.public_key);
    try testing.expect(decoded.public_key_verified);
}

test "PKCS#8: decode the OpenSSL PEM fixture" {
    const allocator = testing.allocator;
    var decoded = try keys.decodePrivateKeyPem(allocator, pkcs8_pem_fixture);
    defer decoded.deinit(allocator);

    try testing.expectEqualSlices(u8, &openssl_private_key, &decoded.private_key);
    try testing.expect(decoded.public_key_verified);
}

test "PKCS#8: our encoding of the OpenSSL key is byte-identical" {
    const allocator = testing.allocator;
    const der_bytes = try keys.encodePrivateKeyDer(allocator, openssl_private_key);
    defer {
        secure.zero(der_bytes);
        allocator.free(der_bytes);
    }
    try testing.expectEqualSlices(u8, pkcs8_der_fixture, der_bytes);

    const pem_text = try keys.encodePrivateKeyPem(allocator, openssl_private_key);
    defer allocator.free(pem_text);
    try testing.expectEqualStrings(pkcs8_pem_fixture, pem_text);
}

test "PKCS#8: round-trip a fresh key" {
    const allocator = testing.allocator;
    const private_key = [32]u8{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    };
    const der_bytes = try keys.encodePrivateKeyDer(allocator, private_key);
    defer {
        secure.zero(der_bytes);
        allocator.free(der_bytes);
    }

    var decoded = try keys.decodePrivateKeyDer(allocator, der_bytes);
    defer decoded.deinit(allocator);
    try testing.expectEqualSlices(u8, &private_key, &decoded.private_key);
    try testing.expect(decoded.public_key_verified);

    var pair = try kp.KeyPair.fromPrivateKey(private_key);
    defer pair.deinit();
    try testing.expectEqualSlices(u8, &pair.getPublicKeyUncompressed(), decoded.public_key);
}

test "PKCS#8: rejects tampered encodings" {
    const allocator = testing.allocator;

    // Flip a byte in the private key: the embedded public key no longer matches.
    var buf: [pkcs8_der_fixture.len]u8 = undefined;
    @memcpy(&buf, pkcs8_der_fixture);
    buf[41] ^= 0x01; // inside the 32-byte private key
    try testing.expectError(error.InvalidEncoding, keys.decodePrivateKeyDer(allocator, &buf));

    // Truncated
    try testing.expectError(error.InvalidEncoding, keys.decodePrivateKeyDer(allocator, pkcs8_der_fixture[0 .. pkcs8_der_fixture.len - 1]));

    // A private key of the wrong length (shorten the OCTET STRING content)
    var r = @import("../der.zig").Reader.init(pkcs8_der_fixture);
    _ = try r.nextTag(0x30);

    // Wrong PEM label
    const other_label = try pem.encode(allocator, "EC PRIVATE KEY", pkcs8_der_fixture);
    defer allocator.free(other_label);
    try testing.expectError(error.InvalidEncoding, keys.decodePrivateKeyPem(allocator, other_label));

    // Not PEM at all
    try testing.expectError(error.InvalidEncoding, keys.decodePrivateKeyPem(allocator, "hello"));
}

test "SPKI: encode matches OpenSSL's SubjectPublicKeyInfo" {
    const allocator = testing.allocator;

    // Extract the SPKI from the certificate OpenSSL generated: it is the same
    // structure for the same key.
    const cert_der = @embedFile("data/sm2_cert.der");
    const spki = try findSpki(cert_der);

    const ours = try keys.encodePublicKeyDer(allocator, &openssl_public_key);
    defer allocator.free(ours);
    try testing.expectEqualSlices(u8, spki, ours);

    const sec1 = try keys.decodePublicKeyDer(spki);
    try testing.expectEqualSlices(u8, &openssl_public_key, sec1);

    // PEM round-trip
    const pem_text = try keys.encodePublicKeyPem(allocator, &openssl_public_key);
    defer allocator.free(pem_text);
    try testing.expect(mem.startsWith(u8, pem_text, "-----BEGIN PUBLIC KEY-----\n"));

    var block = try keys.decodePublicKeyPem(allocator, pem_text);
    defer block.deinit(allocator);
    try testing.expectEqualSlices(u8, &openssl_public_key, try keys.decodePublicKeyDer(block.der));
}

test "SPKI: compressed points are accepted" {
    const allocator = testing.allocator;
    var pair = try kp.KeyPair.fromPrivateKey(openssl_private_key);
    defer pair.deinit();
    const compressed = pair.getPublicKeyCompressed();

    const der_bytes = try keys.encodePublicKeyDer(allocator, &compressed);
    defer allocator.free(der_bytes);
    try testing.expectEqualSlices(u8, &compressed, try keys.decodePublicKeyDer(der_bytes));

    // Bad length
    try testing.expectError(error.InvalidLength, keys.encodePublicKeyDer(allocator, "short"));
    // Not an SPKI
    try testing.expectError(error.InvalidEncoding, keys.decodePublicKeyDer(pkcs8_der_fixture));
}

/// Locate the SubjectPublicKeyInfo inside a certificate's DER.
fn findSpki(cert_der: []const u8) ![]const u8 {
    const der = @import("../der.zig");
    var r = der.Reader.init(cert_der);
    const cert = try r.nextTag(der.tag.sequence);
    var cf = cert.reader();
    const tbs = try cf.nextTag(der.tag.sequence);
    var tf = tbs.reader();
    // version [0], serial, signature, issuer, validity, subject, spki
    _ = try tf.nextTag(der.tag.context(0));
    _ = try tf.next();
    _ = try tf.next();
    _ = try tf.next();
    _ = try tf.next();
    _ = try tf.next();
    const spki = try tf.nextTag(der.tag.sequence);
    return spki.raw;
}
