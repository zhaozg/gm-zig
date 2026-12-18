//! Tests for X.509 certificates, CRLs and PKCS#10 requests.
//!
//! The fixtures in `src/test/data/` were generated with OpenSSL 3.6.5 from
//! the SM2 key in `data/sm2_pkcs8.pem`:
//!
//! ```sh
//! openssl genpkey -algorithm SM2 -out sm2_pkcs8.pem
//! openssl req -new -x509 -key sm2_pkcs8.pem -sm3 -days 365 \
//!     -subj "/C=CN/O=GM-Zig Test/CN=gm-zig test cert" -out sm2_cert.pem
//! openssl req -new -key sm2_pkcs8.pem -sm3 -subj "/C=CN/O=GM-Zig Test/CN=csr example"
//! openssl ca -gencrl ...              # with the same key as the CA key
//! # certificate with a subjectAltName, for the hostname checks
//! openssl req -new -x509 -key sm2_pkcs8.pem -sm3 -days 365 \
//!     -subj "/C=CN/O=GM-Zig Test/CN=san example" \
//!     -addext "subjectAltName=DNS:san.example.test,DNS:*.wild.example.test,IP:192.0.2.10,IP:2001:db8::1" \
//!     -out sm2_cert_san.pem
//! openssl verify -CAfile sm2_cert_san.pem -verify_hostname san.example.test sm2_cert_san.pem
//! openssl verify -CAfile sm2_cert_san.pem -verify_ip 192.0.2.10 sm2_cert_san.pem
//! ```
//!
//! so parsing, signature verification and our own encoders are all checked
//! against an independent implementation.

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const x509 = @import("../sm2/x509.zig");
const keys = @import("../sm2/keys.zig");
const kp = @import("../sm2/keypair.zig");
const der = @import("../der.zig");
const pem = @import("../pem.zig");

const cert_fixture = @embedFile("data/sm2_cert.der");
const cert_pem_fixture = @embedFile("data/sm2_cert.pem");
const csr_fixture = @embedFile("data/sm2_csr.der");
const crl_empty_fixture = @embedFile("data/sm2_crl_empty.der");
const crl_revoked_fixture = @embedFile("data/sm2_crl_revoked.der");
const cert_san_fixture = @embedFile("data/sm2_cert_san.der");

/// `n` bytes, each equal to `value`.
fn filled(comptime n: usize, comptime value: u8) [n]u8 {
    return @splat(value);
}

const ca_private_key = [32]u8{
    0xe8, 0xb3, 0x08, 0xb7, 0xaa, 0x49, 0x77, 0xf7, 0x81, 0x48, 0x0f, 0x75, 0xba, 0xa7, 0x0e, 0x54,
    0xac, 0xcc, 0x7f, 0x34, 0x19, 0xba, 0xe4, 0x82, 0x51, 0x06, 0x95, 0x41, 0x4c, 0x89, 0x26, 0x6a,
};

const ca_public_key = [65]u8{
    0x04, 0x4c, 0x2e, 0xd2, 0x17, 0x42, 0x26, 0xf5, 0x3f, 0xfe, 0xbc, 0x19, 0xcd, 0x9f, 0x54, 0x89,
    0xc1, 0x2b, 0xd1, 0xc4, 0xf1, 0xc9, 0xe6, 0xb6, 0xb5, 0x36, 0x7f, 0xec, 0x89, 0x52, 0x37, 0x5b,
    0x88, 0xb4, 0x73, 0xd6, 0x2c, 0xf9, 0x5d, 0x4a, 0x7a, 0xca, 0xed, 0xdc, 0x4e, 0xa8, 0x34, 0x35,
    0x92, 0x5c, 0xe2, 0xcb, 0x09, 0xc5, 0xbb, 0xbb, 0x86, 0xb1, 0x81, 0x47, 0x55, 0xe2, 0x5f, 0x3b,
    0x87,
};

test "Certificate: parse the OpenSSL fixture" {
    const cert = try x509.Certificate.parse(cert_fixture);

    try testing.expectEqual(@as(u8, 3), cert.version);
    try testing.expectEqualSlices(u8, &ca_public_key, cert.subject_public_key);
    try testing.expectEqualStrings("gm-zig test cert", x509.commonName(cert.subject).?);
    try testing.expectEqualStrings("gm-zig test cert", x509.commonName(cert.issuer).?);
    try testing.expect(cert.isSelfSigned());

    // 2026-12-18T12:48:19Z .. 2027-12-18T12:48:19Z (openssl req -days 365)
    try testing.expectEqual(@as(i64, 1_797_598_099), cert.not_before);
    try testing.expectEqual(@as(i64, 1_829_134_099), cert.not_after);
    try testing.expect(cert.not_after > cert.not_before);
    try testing.expectEqual(@as(usize, 20), cert.serial.len);

    // The signature verifies under the certificate's own key.
    try testing.expect(try cert.verify(&ca_public_key));
    try testing.expect(try cert.verify(cert.subject_public_key));

    // ... and not under a different key.
    var other = try kp.KeyPair.fromPrivateKey(filled(32, 0x11));
    defer other.deinit();
    const other_pub = other.getPublicKeyUncompressed();
    try testing.expect(!try cert.verify(&other_pub));

    // The parsed public key matches the key in the PKCS#8 fixture.
    const pub_point = try cert.publicKey();
    try testing.expectEqualSlices(u8, &ca_public_key, &pub_point.toUncompressedSec1());
}

test "Certificate: extensions of the OpenSSL fixture" {
    const cert = try x509.Certificate.parse(cert_fixture);
    var it = cert.extensions();

    var found_ski = false;
    var found_basic = false;
    while (try it.next()) |ext| {
        if (der.oidEql(ext.oid, x509.oid_subject_key_identifier)) found_ski = true;
        if (der.oidEql(ext.oid, x509.oid_basic_constraints)) found_basic = true;
    }
    try testing.expect(found_ski);
    try testing.expect(found_basic);
}

test "Certificate: PEM parsing helper" {
    // The PEM fixture carries the same DER as the binary fixture.
    var block = try pem.decode(testing.allocator, cert_pem_fixture);
    defer block.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.pem_label_certificate, block.label);
    try testing.expectEqualSlices(u8, cert_fixture, block.der);

    const cert = try x509.Certificate.parse(block.der);
    try testing.expect(try cert.verify(&ca_public_key));
}

test "Certificate: build, sign and re-parse a self-signed certificate" {
    const allocator = testing.allocator;

    var ca = try kp.KeyPair.fromPrivateKey(ca_private_key);
    defer ca.deinit();

    const name = try x509.encodeName(allocator, &.{
        .{ .kind = .country, .value = "CN" },
        .{ .kind = .organization, .value = "GM-Zig Test" },
        .{ .kind = .common_name, .value = "built by gm-zig" },
    });
    defer allocator.free(name);

    const basic = try x509.basicConstraintsValue(allocator, true, 0);
    defer allocator.free(basic);
    const usage = try x509.keyUsageValue(allocator, 0x8000 | 0x0020); // digitalSignature | keyCertSign
    defer allocator.free(usage);
    const key_id = try x509.keyIdentifierValue(allocator, &filled(20, 0xAB));
    defer allocator.free(key_id);

    const builder = x509.CertificateBuilder{
        .allocator = allocator,
        .serial = &[_]u8{ 0x01, 0x02, 0x03, 0x04 },
        .issuer = name,
        .subject = name,
        .not_before = 1_797_595_200,
        .not_after = 1_829_131_200,
        .extensions = &.{
            .{ .kind = .basic_constraints, .critical = true, .value = basic },
            .{ .kind = .key_usage, .critical = true, .value = usage },
            .{ .kind = .subject_key_identifier, .value = key_id },
        },
    };
    const cert_der = try builder.toDer(testing.io, ca);
    defer allocator.free(cert_der);

    const cert = try x509.Certificate.parse(cert_der);
    try testing.expectEqual(@as(u8, 3), cert.version);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x02, 0x03, 0x04 }, cert.serial);
    try testing.expectEqualStrings("built by gm-zig", x509.commonName(cert.subject).?);
    try testing.expectEqual(@as(i64, 1_797_595_200), cert.not_before);
    try testing.expectEqual(@as(i64, 1_829_131_200), cert.not_after);
    try testing.expectEqualSlices(u8, &ca_public_key, cert.subject_public_key);
    try testing.expect(try cert.verify(&ca_public_key));
    try testing.expect(cert.isSelfSigned());

    var it = cert.extensions();
    var count: usize = 0;
    var critical_seen: usize = 0;
    while (try it.next()) |ext| {
        count += 1;
        if (ext.critical) critical_seen += 1;
    }
    try testing.expectEqual(@as(usize, 3), count);
    try testing.expectEqual(@as(usize, 2), critical_seen);

    // PEM form round-trips as well (a fresh signature, so compare the parsed
    // fields rather than the bytes).
    const cert_pem = try builder.toPem(testing.io, ca);
    defer allocator.free(cert_pem);
    var block = try pem.decode(allocator, cert_pem);
    defer block.deinit(allocator);
    try testing.expectEqualStrings(x509.pem_label_certificate, block.label);
    const pem_cert = try x509.Certificate.parse(block.der);
    try testing.expectEqualSlices(u8, cert.serial, pem_cert.serial);
    try testing.expectEqualSlices(u8, cert.subject, pem_cert.subject);
    try testing.expect(try pem_cert.verify(&ca_public_key));
}

test "Certificate: an empty serial is rejected" {
    const allocator = testing.allocator;
    var ca = try kp.KeyPair.fromPrivateKey(ca_private_key);
    defer ca.deinit();
    const name = try x509.encodeName(allocator, &.{.{ .kind = .common_name, .value = "x" }});
    defer allocator.free(name);

    const builder = x509.CertificateBuilder{
        .allocator = allocator,
        .serial = "",
        .issuer = name,
        .subject = name,
        .not_before = 1_797_595_200,
        .not_after = 1_829_131_200,
    };
    try testing.expectError(error.InvalidInput, builder.toDer(testing.io, ca));
}

test "Certificate: rejects malformed DER" {
    try testing.expectError(error.InvalidEncoding, x509.Certificate.parse("not a certificate"));
    try testing.expectError(error.InvalidEncoding, x509.Certificate.parse(cert_fixture[0 .. cert_fixture.len - 4]));

    // Flipping a byte in the TBS section breaks the signature but still parses.
    var buf: [cert_fixture.len]u8 = undefined;
    @memcpy(&buf, cert_fixture);
    buf[60] ^= 0x01;
    const tampered = try x509.Certificate.parse(&buf);
    try testing.expect(!try tampered.verify(&ca_public_key));
}

test "CSR: parse the OpenSSL fixture" {
    const csr = try x509.Csr.parse(csr_fixture);

    try testing.expectEqualStrings("csr example", x509.commonName(csr.subject).?);
    try testing.expectEqualSlices(u8, &ca_public_key, csr.subject_public_key);
    try testing.expect(try csr.verify());

    // Tampering with the subject breaks the self-signature.
    var buf: [csr_fixture.len]u8 = undefined;
    @memcpy(&buf, csr_fixture);
    // find the 'c' of "csr example" and flip it
    const needle = "csr example";
    if (mem.indexOf(u8, &buf, needle)) |pos| {
        buf[pos] ^= 0x01;
        const bad = try x509.Csr.parse(&buf);
        try testing.expect(!try bad.verify());
    } else {
        return error.TestUnexpectedResult;
    }
}

test "CSR: build, sign and re-parse" {
    const allocator = testing.allocator;
    var key_pair = try kp.KeyPair.fromPrivateKey(ca_private_key);
    defer key_pair.deinit();
    const pub_key = key_pair.getPublicKeyUncompressed();

    const name = try x509.encodeName(allocator, &.{
        .{ .kind = .country, .value = "CN" },
        .{ .kind = .common_name, .value = "request from gm-zig" },
    });
    defer allocator.free(name);

    const san_usage = try x509.extKeyUsageValue(allocator, true, false);
    defer allocator.free(san_usage);

    const builder = x509.CsrBuilder{
        .allocator = allocator,
        .subject = name,
        .extensions = &.{.{ .kind = .ext_key_usage, .value = san_usage }},
    };
    const csr_der = try builder.toDer(testing.io, key_pair);
    defer allocator.free(csr_der);

    const csr = try x509.Csr.parse(csr_der);
    try testing.expectEqualStrings("request from gm-zig", x509.commonName(csr.subject).?);
    try testing.expectEqualSlices(u8, &pub_key, csr.subject_public_key);
    try testing.expect(try csr.verify());

    var it = csr.extensions();
    var seen = false;
    while (try it.next()) |ext| {
        if (der.oidEql(ext.oid, x509.oid_ext_key_usage)) seen = true;
    }
    try testing.expect(seen);

    const csr_pem = try builder.toPem(testing.io, key_pair);
    defer allocator.free(csr_pem);
    try testing.expect(mem.startsWith(u8, csr_pem, "-----BEGIN CERTIFICATE REQUEST-----\n"));
}

test "CRL: parse the empty OpenSSL CRL" {
    const crl = try x509.Crl.parse(crl_empty_fixture);

    try testing.expectEqual(@as(u8, 2), crl.version);
    try testing.expectEqualStrings("gm-zig test cert", x509.commonName(crl.issuer).?);
    try testing.expect(crl.next_update != null);
    try testing.expect(try crl.verify(&ca_public_key));
    // A different (valid) key must not verify the CRL.
    var other = try kp.KeyPair.fromPrivateKey(filled(32, 0x11));
    defer other.deinit();
    const other_pub = other.getPublicKeyUncompressed();
    try testing.expect(!try crl.verify(&other_pub));

    var it = crl.revoked();
    try testing.expect((try it.next()) == null);
    try testing.expect(!try crl.isRevoked(&[_]u8{ 0x10, 0x00 }));

    var exts = crl.extensions();
    var saw_number = false;
    while (try exts.next()) |ext| {
        if (der.oidEql(ext.oid, x509.oid_crl_number)) saw_number = true;
    }
    try testing.expect(saw_number);
}

test "CRL: parse the OpenSSL CRL with one revoked certificate" {
    const crl = try x509.Crl.parse(crl_revoked_fixture);
    try testing.expect(try crl.verify(&ca_public_key));

    var it = crl.revoked();
    const entry = (try it.next()).?;
    try testing.expectEqualSlices(u8, &[_]u8{ 0x10, 0x00 }, entry.serial); // 0x1000
    try testing.expect(entry.revocation_date > 1_797_000_000);
    try testing.expect((try it.next()) == null);

    try testing.expect(try crl.isRevoked(&[_]u8{ 0x10, 0x00 }));
    // Leading zeros do not matter.
    try testing.expect(try crl.isRevoked(&[_]u8{ 0x00, 0x00, 0x10, 0x00 }));
    try testing.expect(!try crl.isRevoked(&[_]u8{ 0x10, 0x01 }));

    // A tampered CRL must not verify.
    var buf: [crl_revoked_fixture.len]u8 = undefined;
    @memcpy(&buf, crl_revoked_fixture);
    buf[20] ^= 0x01;
    const tampered = x509.Crl.parse(&buf) catch return;
    try testing.expect(!try tampered.verify(&ca_public_key));
}

test "Name: encode and read back the common name" {
    const allocator = testing.allocator;
    const name = try x509.encodeName(allocator, &.{
        .{ .kind = .common_name, .value = "first" },
        .{ .kind = .organization, .value = "org" },
    });
    defer allocator.free(name);

    try testing.expectEqualStrings("first", x509.commonName(name).?);

    const empty = try x509.encodeName(allocator, &.{});
    defer allocator.free(empty);
    try testing.expect(x509.commonName(empty) == null);
}

test "keys: PKCS#8 fixture decodes to the same key as the certificate" {
    const allocator = testing.allocator;
    const pkcs8 = @embedFile("data/sm2_pkcs8.der");
    var decoded = try keys.decodePrivateKeyDer(allocator, pkcs8);
    defer decoded.deinit(allocator);

    const cert = try x509.Certificate.parse(cert_fixture);
    try testing.expectEqualSlices(u8, &ca_public_key, decoded.public_key);
    try testing.expectEqualSlices(u8, cert.subject_public_key, decoded.public_key);
    try testing.expectEqualSlices(u8, &ca_private_key, &decoded.private_key);
}

test "Certificate: hostname matching agrees with `openssl verify`" {
    const cert = try x509.Certificate.parse(cert_san_fixture);

    // `openssl verify -verify_hostname` says OK for these three.
    try testing.expect(try cert.verifyHostName("san.example.test"));
    try testing.expect(try cert.verifyHostName("node.wild.example.test"));
    // `openssl verify -verify_ip 192.0.2.10` says OK.
    try testing.expect(try cert.verifyHostName("192.0.2.10"));
    try testing.expect(try cert.verifyHostName("2001:db8::1"));

    // `openssl verify -verify_hostname other.test` fails with
    // "hostname mismatch" — and so does this, even though the CN is present.
    try testing.expect(!try cert.verifyHostName("other.test"));
    try testing.expect(!try cert.verifyHostName("wild.example.test"));
    try testing.expect(!try cert.verifyHostName("a.b.wild.example.test"));
    try testing.expect(!try cert.verifyHostName("192.0.2.11"));
    try testing.expectEqualStrings("san example", x509.commonName(cert.subject).?);
}

test "Certificate: hostname matching follows the subjectAltName" {
    const allocator = testing.allocator;
    var ca = try kp.KeyPair.fromPrivateKey(ca_private_key);
    defer ca.deinit();

    const name = try x509.encodeName(allocator, &.{
        .{ .kind = .common_name, .value = "fallback.example.test" },
    });
    defer allocator.free(name);

    const san = try x509.subjectAltNameValue(allocator, &.{
        .{ .dns = "sigil.example.test" },
        .{ .dns = "*.wild.example.test" },
        .{ .ip = &[_]u8{ 192, 0, 2, 10 } },
        .{ .ip = &[_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
    });
    defer allocator.free(san);

    const builder = x509.CertificateBuilder{
        .allocator = allocator,
        .serial = &[_]u8{0x2a},
        .issuer = name,
        .subject = name,
        .not_before = 1_797_595_200,
        .not_after = 1_829_131_200,
        .extensions = &.{
            .{ .kind = .subject_alt_name, .value = san },
        },
    };
    const cert_der = try builder.toDer(testing.io, ca);
    defer allocator.free(cert_der);
    const cert = try x509.Certificate.parse(cert_der);

    // The SAN entries win over the common name (RFC 6125).
    try testing.expect(try cert.verifyHostName("sigil.example.test"));
    try testing.expect(try cert.verifyHostName("SIGIL.example.TEST")); // case-insensitive
    try testing.expect(try cert.verifyHostName("node.wild.example.test"));
    try testing.expect(try cert.verifyHostName("192.0.2.10"));
    try testing.expect(try cert.verifyHostName("2001:db8::1"));

    // The CN is only used when there is no SAN at all, so it must not match.
    try testing.expect(!try cert.verifyHostName("fallback.example.test"));
    // A wildcard covers exactly one label, never the apex or two labels.
    try testing.expect(!try cert.verifyHostName("wild.example.test"));
    try testing.expect(!try cert.verifyHostName("a.b.wild.example.test"));
    try testing.expect(!try cert.verifyHostName("sigil.example.test.evil.test"));
    try testing.expect(!try cert.verifyHostName("192.0.2.11"));
    try testing.expect(!try cert.verifyHostName(""));

    // Without a subjectAltName the common name is what is checked.
    const cn_only_builder = x509.CertificateBuilder{
        .allocator = allocator,
        .serial = &[_]u8{0x2b},
        .issuer = name,
        .subject = name,
        .not_before = 1_797_595_200,
        .not_after = 1_829_131_200,
    };
    const cn_der = try cn_only_builder.toDer(testing.io, ca);
    defer allocator.free(cn_der);
    const cn_cert = try x509.Certificate.parse(cn_der);
    try testing.expect(try cn_cert.verifyHostName("fallback.example.test"));
    try testing.expect(!try cn_cert.verifyHostName("other.example.test"));
}

test "Certificate: a malformed subjectAltName is rejected, not walked" {
    const allocator = testing.allocator;
    var ca = try kp.KeyPair.fromPrivateKey(ca_private_key);
    defer ca.deinit();
    const name = try x509.encodeName(allocator, &.{.{ .kind = .common_name, .value = "x" }});
    defer allocator.free(name);

    // A GeneralNames SEQUENCE whose child claims more bytes than exist.
    const broken = [_]u8{ 0x30, 0x04, 0x82, 0x05, 'a', 'b' };
    const builder = x509.CertificateBuilder{
        .allocator = allocator,
        .serial = &[_]u8{0x2c},
        .issuer = name,
        .subject = name,
        .not_before = 1_797_595_200,
        .not_after = 1_829_131_200,
        .extensions = &.{.{ .kind = .subject_alt_name, .value = &broken }},
    };
    const cert_der = try builder.toDer(testing.io, ca);
    defer allocator.free(cert_der);
    const cert = try x509.Certificate.parse(cert_der);

    // Our bounds-checked reader refuses it before std walks the entries.
    try testing.expectError(error.InvalidEncoding, cert.verifyHostName("abc"));
}

test "subjectAltNameValue: entry validation" {
    const allocator = testing.allocator;
    try testing.expectError(error.InvalidInput, x509.subjectAltNameValue(allocator, &.{}));
    // An IP entry must be 4 or 16 octets.
    try testing.expectError(error.InvalidLength, x509.subjectAltNameValue(allocator, &.{
        .{ .ip = &[_]u8{ 192, 0, 2 } },
    }));
    // The encoding itself is a SEQUENCE of context-specific entries.
    const san = try x509.subjectAltNameValue(allocator, &.{.{ .dns = "a.test" }});
    defer allocator.free(san);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x30, 0x08, 0x82, 0x06 } ++ "a.test".*, san);
}
