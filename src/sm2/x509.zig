//! SM2 in X.509: certificates, CRLs and PKCS#10 requests (RFC 5280, RFC 2986).
//!
//! Everything is signed and verified with SM2-with-SM3
//! (`1.2.156.10197.1.501`) using the default SM2 user identity
//! `"1234567812345678"`, which is what OpenSSL and GmSSL use for certificates.
//!
//! ```zig
//! // Parse a certificate produced by OpenSSL and check its signature.
//! const cert = try gmlib.sm2.x509.Certificate.parse(cert_der);
//! const ok = try cert.verify(issuer_public_key_sec1);
//!
//! // Build a self-signed certificate.
//! var builder = gmlib.sm2.x509.CertificateBuilder{
//!     .allocator = allocator,
//!     .serial = &[_]u8{ 0x01 },
//!     .issuer = name_der,
//!     .subject = name_der,
//!     .not_before = 1797595200,
//!     .not_after = 1829131200,
//! };
//! const encoded = try builder.toDer(io, key_pair);
//! ```
//!
//! # Relation to `std.crypto.Certificate`
//!
//! The DER primitives come from `src/der.zig`, which builds its identifier
//! octets on `std.crypto.Certificate.der.Identifier` and decodes `UTCTime` /
//! `GeneralizedTime` with `std.crypto.Certificate.parseTime`. Hostname
//! matching (`Certificate.verifyHostName`) is
//! `std.crypto.Certificate.Parsed.verifyHostName`.
//!
//! The structural parsing and the signing stay here because std cannot read
//! SM2 objects: `std.crypto.Certificate.parse` has no SM2-with-SM3 entry in its
//! algorithm table, and `std.crypto.Certificate.der.Element.parse` trusts the
//! length octets (the readers here bounds-check instead).
//!
//! Errors: `InvalidEncoding` for malformed or unexpected DER,
//! `InvalidLength`, `InvalidInput`, `OutOfMemory`, and the SM2 curve errors
//! (`IdentityElement`, `NonCanonical`, `NotSquare`, `InvalidPoint`).

const std = @import("std");
const mem = std.mem;
const der = @import("../der.zig");
const pem = @import("../pem.zig");
const secure = @import("../secure.zig");
const sm3 = @import("../sm3.zig");
const keys = @import("keys.zig");
const kp = @import("keypair.zig");
const signature = @import("signature.zig");
const SM2 = @import("group.zig").SM2;

/// std's certificate support: used for `Parsed.verifyHostName` and for the
/// `der.Element.Slice` offsets that view needs.
const std_cert = std.crypto.Certificate;
const cert_der = std_cert.der;

/// `SM2-with-SM3` signature algorithm (GM/T 0091, OID `1.2.156.10197.1.501`).
pub const oid_sm2_with_sm3 = "1.2.156.10197.1.501";
/// `SM3` digest algorithm (`1.2.156.10197.1.401`).
pub const oid_sm3 = "1.2.156.10197.1.401";
/// `commonName` attribute (`2.5.4.3`).
pub const oid_common_name = "2.5.4.3";
/// `countryName` attribute (`2.5.4.6`).
pub const oid_country = "2.5.4.6";
/// `localityName` attribute (`2.5.4.7`).
pub const oid_locality = "2.5.4.7";
/// `stateOrProvinceName` attribute (`2.5.4.8`).
pub const oid_state = "2.5.4.8";
/// `organizationName` attribute (`2.5.4.10`).
pub const oid_organization = "2.5.4.10";
/// `organizationalUnitName` attribute (`2.5.4.11`).
pub const oid_organizational_unit = "2.5.4.11";
/// `subjectAltName` extension (`2.5.29.17`).
pub const oid_subject_alt_name = "2.5.29.17";
/// `basicConstraints` extension (`2.5.29.19`).
pub const oid_basic_constraints = "2.5.29.19";
/// `keyUsage` extension (`2.5.29.15`).
pub const oid_key_usage = "2.5.29.15";
/// `extKeyUsage` extension (`2.5.29.37`).
pub const oid_ext_key_usage = "2.5.29.37";
/// `subjectKeyIdentifier` extension (`2.5.29.14`).
pub const oid_subject_key_identifier = "2.5.29.14";
/// `authorityKeyIdentifier` extension (`2.5.29.35`).
pub const oid_authority_key_identifier = "2.5.29.35";
/// `cRLNumber` extension (`2.5.29.20`).
pub const oid_crl_number = "2.5.29.20";
/// `id-kp-serverAuth` extended key usage (`1.3.6.1.5.5.7.3.1`).
pub const oid_server_auth = "1.3.6.1.5.5.7.3.1";
/// `id-kp-clientAuth` extended key usage (`1.3.6.1.5.5.7.3.2`).
pub const oid_client_auth = "1.3.6.1.5.5.7.3.2";

/// The SM2 user identity the standard suggests for signatures
/// (`GM/T 0003.2-2012`); GmSSL uses it for X.509 objects, while OpenSSL signs
/// with an empty identity. Verification accepts both (see
/// `Certificate.verifyWithId` for an explicit choice).
pub const default_sm2_id = "1234567812345678";

/// PEM labels used for the objects in this module.
pub const pem_label_certificate = "CERTIFICATE";
/// PEM label of a PKCS#10 certificate request.
pub const pem_label_request = "CERTIFICATE REQUEST";
/// PEM label of a CRL.
pub const pem_label_crl = "X509 CRL";

/// Errors returned by this module.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`.
pub const Error = error{
    /// The DER is malformed, truncated, or has an unexpected shape.
    InvalidEncoding,
    /// A field had an impossible length.
    InvalidLength,
    /// An argument was unusable (e.g. an empty serial number).
    InvalidInput,
    /// The SM2 private key is zero or a multiple of the group order.
    IdentityElement,
    /// The SM2 private key is `n - 1`, for which `1 + d = 0` has no inverse
    /// and no signature exists.
    InvalidKey,
    /// A coordinate or scalar was not in canonical form.
    NonCanonical,
    /// A public key coordinate has no square root on the curve.
    NotSquare,
    /// A public key point is not on the SM2 curve.
    InvalidPoint,
    /// Allocation failed.
    OutOfMemory,
};

/// One parsed X.509 extension.
pub const Extension = struct {
    /// The extension OID content octets (compare with `der.oidEql`).
    oid: []const u8,
    /// The `critical` flag.
    critical: bool,
    /// The DER of the extension value (the content of the `extnValue` OCTET
    /// STRING, i.e. the inner structure such as a `BasicConstraints`).
    value: []const u8,
};

/// Iterator over the extensions of a certificate, CRL or request.
pub const ExtensionIterator = struct {
    reader: der.Reader,
    done: bool = false,

    /// Return the next extension, or `null` when the list is exhausted.
    ///
    /// Errors: `InvalidEncoding` when an extension is malformed.
    pub fn next(self: *ExtensionIterator) Error!?Extension {
        if (self.done or self.reader.atEnd()) return null;
        const seq = self.reader.nextTag(der.tag.sequence) catch |err| return err;

        var f = seq.reader();
        const oid = f.nextContent(der.tag.oid) catch |err| return err;
        var critical = false;
        var value_el = f.next() catch |err| return err;
        if (value_el.id == der.tag.boolean) {
            critical = value_el.content.len == 1 and value_el.content[0] != 0;
            value_el = f.next() catch |err| return err;
        }
        if (value_el.id != der.tag.octet_string) return error.InvalidEncoding;

        return Extension{
            .oid = oid,
            .critical = critical,
            .value = value_el.content,
        };
    }
};

/// A parsed X.509 certificate.
pub const Certificate = struct {
    /// The complete certificate DER.
    raw: []const u8,
    /// The DER of `tbsCertificate` — the bytes the signature covers.
    tbs: []const u8,
    /// X.509 version: 1, 2 or 3.
    version: u8,
    /// Serial number as a big-endian magnitude.
    serial: []const u8,
    /// Issuer `Name` DER.
    issuer: []const u8,
    /// Subject `Name` DER.
    subject: []const u8,
    /// `notBefore` as a Unix timestamp.
    not_before: i64,
    /// `notAfter` as a Unix timestamp.
    not_after: i64,
    /// Subject public key as SEC1 bytes (65 uncompressed or 33 compressed).
    subject_public_key: []const u8,
    /// Signature algorithm OID content octets.
    signature_algorithm: []const u8,
    /// Signature value (DER `SEQUENCE { r, s }`).
    signature: []const u8,
    /// The `Extensions` SEQUENCE content, empty when the certificate has none.
    extensions_raw: []const u8,

    /// Parse a DER certificate.
    ///
    /// Errors: `InvalidEncoding`, `InvalidLength`.
    pub fn parse(raw: []const u8) Error!Certificate {
        var r = der.Reader.init(raw);
        const cert = try r.nextTag(der.tag.sequence);
        try r.finish();

        var cf = cert.reader();
        const tbs = try cf.nextTag(der.tag.sequence);
        const sig_alg = try cf.nextTag(der.tag.sequence);
        const sig_bits = try cf.nextContent(der.tag.bit_string);
        try cf.finish();

        if (sig_bits.len < 2 or sig_bits[0] != 0) return error.InvalidEncoding;

        const alg_oid = try outerSignatureOid(sig_alg);
        if (!der.oidEql(alg_oid, oid_sm2_with_sm3)) return error.InvalidEncoding;

        var tf = tbs.reader();

        // version [0] EXPLICIT Version DEFAULT v1
        var version: u8 = 1;
        var el = try tf.peek();
        if (el.id == der.tag.context(0)) {
            _ = try tf.next();
            var vr = el.reader();
            const v = try vr.nextTag(der.tag.integer);
            if (v.content.len != 1) return error.InvalidEncoding;
            version = v.content[0] + 1;
            if (version < 2 or version > 3) return error.InvalidEncoding;
        }

        const serial = try tf.nextContent(der.tag.integer);
        const tbs_sig_alg = try tf.nextTag(der.tag.sequence);
        const tbs_alg_oid = try outerSignatureOid(tbs_sig_alg);
        if (!der.oidEql(tbs_alg_oid, oid_sm2_with_sm3)) return error.InvalidEncoding;

        const issuer = (try tf.nextTag(der.tag.sequence)).raw;

        const validity = try tf.nextTag(der.tag.sequence);
        var vf = validity.reader();
        const not_before_el = try vf.next();
        const not_before = try der.parseTime(not_before_el);
        const not_after_el = try vf.next();
        const not_after = try der.parseTime(not_after_el);
        try vf.finish();

        const subject = (try tf.nextTag(der.tag.sequence)).raw;

        const spki = try tf.nextTag(der.tag.sequence);
        const subject_public_key = try keys.decodePublicKeyDer(spki.raw);

        var extensions_raw: []const u8 = "";
        while (!tf.atEnd()) {
            const field = try tf.next();
            if (field.id == der.tag.context(3)) {
                var er = der.Reader.init(field.content);
                const exts = try er.nextTag(der.tag.sequence);
                try er.finish();
                extensions_raw = exts.content;
            }
            // issuerUniqueID / subjectUniqueID ([1], [2]) are ignored.
        }

        return .{
            .raw = cert.raw,
            .tbs = tbs.raw,
            .version = version,
            .serial = serial,
            .issuer = issuer,
            .subject = subject,
            .not_before = not_before,
            .not_after = not_after,
            .subject_public_key = subject_public_key,
            .signature_algorithm = alg_oid,
            .signature = sig_bits[1..],
            .extensions_raw = extensions_raw,
        };
    }

    /// Iterate the certificate extensions (empty for v1/v2 certificates).
    pub fn extensions(self: Certificate) ExtensionIterator {
        return .{ .reader = der.Reader.init(self.extensions_raw) };
    }

    /// The subject public key as an `SM2` point.
    ///
    /// Errors: `InvalidEncoding`, `InvalidLength`, `InvalidPoint`,
    /// `NonCanonical`, `NotSquare`.
    pub fn publicKey(self: Certificate) Error!SM2 {
        return publicKeyFromSec1(self.subject_public_key);
    }

    /// Verify the certificate signature against `issuer_sec1`, the issuer's
    /// public key in SEC1 form.
    ///
    /// Errors: `InvalidEncoding`/`InvalidPoint`/... for a malformed issuer key
    /// or signature; an invalid signature is reported as `false`.
    pub fn verify(self: Certificate, issuer_sec1: []const u8) Error!bool {
        return verifySm2AnyId(self.tbs, self.signature, issuer_sec1);
    }

    /// Verify the certificate signature with an explicit SM2 user identity.
    ///
    /// Errors: like `verify`.
    pub fn verifyWithId(self: Certificate, issuer_sec1: []const u8, user_id: []const u8) Error!bool {
        return verifySm2(self.tbs, self.signature, issuer_sec1, user_id);
    }

    /// True when the certificate's subject is its issuer (self-signed).
    pub fn isSelfSigned(self: Certificate) bool {
        return mem.eql(u8, self.issuer, self.subject);
    }

    /// Check `host_name` against the names in the certificate.
    ///
    /// The matching is std's (`std.crypto.Certificate.Parsed.verifyHostName`):
    /// the `subjectAltName` `dNSName` entries (case-insensitive, `*` allowed in
    /// the left-most label only) and `iPAddress` entries are tried, and the
    /// subject `commonName` is used only when the certificate carries no
    /// `subjectAltName` at all — the RFC 6125 order.
    ///
    /// Only names are checked; use `verify` for the signature and compare
    /// `not_before` / `not_after` with the current time yourself.
    ///
    /// Returns `false` when no name matches. Errors: `InvalidEncoding` when the
    /// `subjectAltName` extension is not well-formed DER.
    pub fn verifyHostName(self: Certificate, host_name: []const u8) Error!bool {
        var san_value: []const u8 = "";
        var it = self.extensions();
        while (try it.next()) |ext| {
            if (der.oidEql(ext.oid, oid_subject_alt_name)) {
                san_value = ext.value;
                break;
            }
        }
        // std's SAN walk trusts the length octets, so check them here first.
        try validateGeneralNames(san_value);

        // Only `verifyHostName` runs on this view, so the signature and key
        // fields are placeholders — std has no SM2-with-SM3 verifier.
        const parsed = std_cert.Parsed{
            .certificate = .{ .buffer = self.raw, .index = 0 },
            .issuer_slice = .empty,
            .subject_slice = .empty,
            .common_name_slice = try sliceIn(self.raw, commonName(self.subject) orelse ""),
            .signature_slice = .empty,
            .signature_algorithm = .sha256WithRSAEncryption,
            .pub_key_algo = .{ .rsaEncryption = {} },
            .pub_key_slice = .empty,
            .message_slice = .empty,
            .subject_alt_name_slice = try sliceIn(self.raw, san_value),
            .validity = .{ .not_before = 0, .not_after = 0 },
            .version = .v3,
        };

        parsed.verifyHostName(host_name) catch |err| switch (err) {
            error.CertificateHostMismatch => return false,
            error.CertificateFieldHasInvalidLength => return error.InvalidEncoding,
        };
        return true;
    }
};

/// A revoked certificate entry of a CRL.
pub const RevokedCertificate = struct {
    /// Serial number as a big-endian magnitude.
    serial: []const u8,
    /// `revocationDate` as a Unix timestamp.
    revocation_date: i64,
};

/// Iterator over the `revokedCertificates` of a CRL.
pub const RevokedIterator = struct {
    reader: der.Reader,

    /// Return the next revoked entry, or `null` at the end of the list.
    ///
    /// Errors: `InvalidEncoding` when an entry is malformed.
    pub fn next(self: *RevokedIterator) Error!?RevokedCertificate {
        if (self.reader.atEnd()) return null;
        const entry = try self.reader.nextTag(der.tag.sequence);
        var f = entry.reader();
        const serial = try f.nextContent(der.tag.integer);
        const date = try der.parseTime(try f.next());
        return RevokedCertificate{ .serial = serial, .revocation_date = date };
    }
};

/// A parsed X.509 certificate revocation list.
pub const Crl = struct {
    /// The DER of `tbsCertList` — the bytes the signature covers.
    tbs: []const u8,
    /// X.509 version: 1 or 2.
    version: u8,
    /// Issuer `Name` DER.
    issuer: []const u8,
    /// `thisUpdate` as a Unix timestamp.
    this_update: i64,
    /// `nextUpdate` as a Unix timestamp, `null` when absent.
    next_update: ?i64,
    /// Content of the `revokedCertificates` SEQUENCE (empty when there are
    /// none).
    revoked_raw: []const u8,
    /// Signature algorithm OID content octets.
    signature_algorithm: []const u8,
    /// Signature value (DER `SEQUENCE { r, s }`).
    signature: []const u8,
    /// Content of the CRL `Extensions` SEQUENCE, empty when absent.
    extensions_raw: []const u8,

    /// Parse a DER CRL.
    ///
    /// Errors: `InvalidEncoding`, `InvalidLength`.
    pub fn parse(raw: []const u8) Error!Crl {
        var r = der.Reader.init(raw);
        const list = try r.nextTag(der.tag.sequence);
        try r.finish();

        var lf = list.reader();
        const tbs = try lf.nextTag(der.tag.sequence);
        const sig_alg = try lf.nextTag(der.tag.sequence);
        const sig_bits = try lf.nextContent(der.tag.bit_string);
        try lf.finish();
        if (sig_bits.len < 2 or sig_bits[0] != 0) return error.InvalidEncoding;

        const alg_oid = try outerSignatureOid(sig_alg);
        if (!der.oidEql(alg_oid, oid_sm2_with_sm3)) return error.InvalidEncoding;

        var tf = tbs.reader();

        var version: u8 = 1;
        var el = try tf.peek();
        if (el.id == der.tag.integer) {
            _ = try tf.next();
            if (el.content.len != 1) return error.InvalidEncoding;
            version = el.content[0] + 1;
        }

        const tbs_alg = try tf.nextTag(der.tag.sequence);
        if (!der.oidEql(try outerSignatureOid(tbs_alg), oid_sm2_with_sm3)) return error.InvalidEncoding;

        const issuer = (try tf.nextTag(der.tag.sequence)).raw;
        const this_update_el = try tf.next();
        const this_update = try der.parseTime(this_update_el);

        var next_update: ?i64 = null;
        var revoked_raw: []const u8 = "";
        var extensions_raw: []const u8 = "";

        while (!tf.atEnd()) {
            el = try tf.next();
            switch (el.id) {
                der.tag.utc_time, der.tag.generalized_time => {
                    next_update = try der.parseTime(el);
                },
                der.tag.sequence => {
                    revoked_raw = el.content;
                },
                der.tag.context(0) => {
                    var er = der.Reader.init(el.content);
                    const exts = try er.nextTag(der.tag.sequence);
                    try er.finish();
                    extensions_raw = exts.content;
                },
                else => return error.InvalidEncoding,
            }
        }

        return .{
            .tbs = tbs.raw,
            .version = version,
            .issuer = issuer,
            .this_update = this_update,
            .next_update = next_update,
            .revoked_raw = revoked_raw,
            .signature_algorithm = alg_oid,
            .signature = sig_bits[1..],
            .extensions_raw = extensions_raw,
        };
    }

    /// Iterate the revoked certificates.
    pub fn revoked(self: Crl) RevokedIterator {
        return .{ .reader = der.Reader.init(self.revoked_raw) };
    }

    /// Iterate the CRL extensions.
    pub fn extensions(self: Crl) ExtensionIterator {
        return .{ .reader = der.Reader.init(self.extensions_raw) };
    }

    /// True when `serial` (a big-endian magnitude, leading zeros ignored)
    /// appears in the CRL.
    ///
    /// Errors: `InvalidEncoding` when the revoked list is malformed.
    pub fn isRevoked(self: Crl, serial: []const u8) Error!bool {
        var it = self.revoked();
        while (try it.next()) |entry| {
            if (serialEql(entry.serial, serial)) return true;
        }
        return false;
    }

    /// Verify the CRL signature against `issuer_sec1`.
    ///
    /// Errors: `InvalidEncoding` and friends for malformed input; an invalid
    /// signature is reported as `false`.
    pub fn verify(self: Crl, issuer_sec1: []const u8) Error!bool {
        return verifySm2AnyId(self.tbs, self.signature, issuer_sec1);
    }

    /// Verify the CRL signature with an explicit SM2 user identity.
    ///
    /// Errors: like `verify`.
    pub fn verifyWithId(self: Crl, issuer_sec1: []const u8, user_id: []const u8) Error!bool {
        return verifySm2(self.tbs, self.signature, issuer_sec1, user_id);
    }
};

/// A parsed PKCS#10 certificate request.
pub const Csr = struct {
    /// The DER of `certificationRequestInfo` — the bytes the signature covers.
    tbs: []const u8,
    /// Subject `Name` DER.
    subject: []const u8,
    /// Subject public key as SEC1 bytes (65 uncompressed or 33 compressed).
    subject_public_key: []const u8,
    /// Signature value (DER `SEQUENCE { r, s }`).
    signature: []const u8,
    /// Signature algorithm OID content octets.
    signature_algorithm: []const u8,
    /// The `extensionRequest` attribute value: the `Extensions` SEQUENCE
    /// content, empty when the request carries no requested extensions.
    extensions_raw: []const u8,

    /// Parse a DER PKCS#10 request.
    ///
    /// Errors: `InvalidEncoding`, `InvalidLength`.
    pub fn parse(raw: []const u8) Error!Csr {
        var r = der.Reader.init(raw);
        const req = try r.nextTag(der.tag.sequence);
        try r.finish();

        var rf = req.reader();
        const info = try rf.nextTag(der.tag.sequence);
        const sig_alg = try rf.nextTag(der.tag.sequence);
        const sig_bits = try rf.nextContent(der.tag.bit_string);
        try rf.finish();
        if (sig_bits.len < 2 or sig_bits[0] != 0) return error.InvalidEncoding;

        const alg_oid = try outerSignatureOid(sig_alg);
        if (!der.oidEql(alg_oid, oid_sm2_with_sm3)) return error.InvalidEncoding;

        var f = info.reader();
        const version = try f.nextTag(der.tag.integer);
        if (version.content.len != 1 or version.content[0] != 0) return error.InvalidEncoding;
        const subject = (try f.nextTag(der.tag.sequence)).raw;
        const spki = try f.nextTag(der.tag.sequence);
        const subject_public_key = try keys.decodePublicKeyDer(spki.raw);

        var extensions_raw: []const u8 = "";
        if (!f.atEnd()) {
            const attributes = try f.nextTag(der.tag.context(0));
            var af = der.Reader.init(attributes.content);
            while (!af.atEnd()) {
                const attr = try af.nextTag(der.tag.sequence);
                var atf = attr.reader();
                const oid = try atf.nextContent(der.tag.oid);
                if (der.oidEql(oid, "1.2.840.113549.1.9.14")) { // extensionRequest
                    const values = try atf.nextTag(der.tag.set);
                    var vf = values.reader();
                    const exts = try vf.nextTag(der.tag.sequence);
                    extensions_raw = exts.content;
                }
            }
        }

        return .{
            .tbs = info.raw,
            .subject = subject,
            .subject_public_key = subject_public_key,
            .signature = sig_bits[1..],
            .signature_algorithm = alg_oid,
            .extensions_raw = extensions_raw,
        };
    }

    /// Iterate the requested extensions.
    pub fn extensions(self: Csr) ExtensionIterator {
        return .{ .reader = der.Reader.init(self.extensions_raw) };
    }

    /// Verify the request's self-signature.
    ///
    /// Errors: `InvalidEncoding` and friends for malformed input; an invalid
    /// signature is reported as `false`.
    pub fn verify(self: Csr) Error!bool {
        return verifySm2AnyId(self.tbs, self.signature, self.subject_public_key);
    }

    /// Verify the request signature with an explicit SM2 user identity.
    ///
    /// Errors: like `verify`.
    pub fn verifyWithId(self: Csr, user_id: []const u8) Error!bool {
        return verifySm2(self.tbs, self.signature, self.subject_public_key, user_id);
    }
};

/// One attribute of a distinguished name.
pub const NameAttribute = struct {
    /// Which attribute this is.
    kind: Kind,
    /// The attribute value.
    value: []const u8,

    /// The X.500 attribute types `encodeName` supports.
    pub const Kind = enum {
        /// `C`, country name (PrintableString).
        country,
        /// `ST`, state or province.
        state,
        /// `L`, locality.
        locality,
        /// `O`, organization.
        organization,
        /// `OU`, organizational unit.
        organizational_unit,
        /// `CN`, common name.
        common_name,
    };
};

/// Encode a distinguished name (`Name ::= SEQUENCE OF RelativeDistinguishedName`)
/// from `attributes`, in order.
///
/// Errors: `OutOfMemory`.
pub fn encodeName(allocator: std.mem.Allocator, attributes: []const NameAttribute) std.mem.Allocator.Error![]u8 {
    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    for (attributes) |attr| {
        const rdn = b.mark();
        {
            const atv = b.mark();
            switch (attr.kind) {
                .country => try b.oid(oid_country),
                .state => try b.oid(oid_state),
                .locality => try b.oid(oid_locality),
                .organization => try b.oid(oid_organization),
                .organizational_unit => try b.oid(oid_organizational_unit),
                .common_name => try b.oid(oid_common_name),
            }
            if (attr.kind == .country) {
                try b.printableString(attr.value);
            } else {
                try b.utf8String(attr.value);
            }
            try b.end(atv, der.tag.sequence);
        }
        try b.end(rdn, der.tag.set);
    }
    try b.end(start, der.tag.sequence);
    return b.toOwnedSlice();
}

/// Extract the first `commonName` value from a DER `Name`.
///
/// Returns `null` when the name has no CN.
pub fn commonName(name_der: []const u8) ?[]const u8 {
    var r = der.Reader.init(name_der);
    const name = r.nextTag(der.tag.sequence) catch return null;
    var rdns = name.reader();
    while (!rdns.atEnd()) {
        const rdn = rdns.nextTag(der.tag.set) catch return null;
        var children = rdn.reader();
        while (!children.atEnd()) {
            const atv = children.nextTag(der.tag.sequence) catch return null;
            var f = atv.reader();
            const oid = f.nextContent(der.tag.oid) catch return null;
            const value = f.next() catch return null;
            if (der.oidEql(oid, oid_common_name)) return value.content;
        }
    }
    return null;
}

/// Build the DER value of a `BasicConstraints` extension.
///
/// Errors: `OutOfMemory`.
pub fn basicConstraintsValue(allocator: std.mem.Allocator, is_ca: bool, path_len: ?u32) std.mem.Allocator.Error![]u8 {
    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    if (is_ca) try b.tlv(der.tag.boolean, &[_]u8{0xff});
    if (path_len) |len| try b.integerFromU64(len);
    try b.end(start, der.tag.sequence);
    return b.toOwnedSlice();
}

/// Build the DER value of a `KeyUsage` extension (the `BIT STRING` TLV).
///
/// `bits` uses the RFC 5280 numbering: bit 0 (`digitalSignature`) is the most
/// significant bit of the first content byte, so e.g. `0x8000` is
/// `digitalSignature` alone.
///
/// Errors: `OutOfMemory`.
pub fn keyUsageValue(allocator: std.mem.Allocator, bits: u16) std.mem.Allocator.Error![]u8 {
    var highest: usize = 0;
    var any = false;
    for (0..16) |i| {
        if (bits & (@as(u16, 1) << @intCast(15 - i)) != 0) {
            highest = i;
            any = true;
        }
    }
    const total_bits: usize = if (any) highest + 1 else 1;
    const nbytes = (total_bits + 7) / 8;

    var content: [4]u8 = @splat(0);
    content[0] = @intCast(nbytes * 8 - total_bits);
    for (0..nbytes) |j| {
        content[1 + j] = @truncate(bits >> @intCast(16 - 8 * (j + 1)));
    }

    var b = der.Builder.init(allocator);
    defer b.deinit();
    try b.tlv(der.tag.bit_string, content[0 .. 1 + nbytes]);
    return b.toOwnedSlice();
}

/// Input for one extension when building a certificate or a request.
pub const ExtensionInput = struct {
    /// Which extension this is.
    kind: Kind,
    /// Whether to mark it critical.
    critical: bool = false,
    /// The DER of the extension value (see `basicConstraintsValue`,
    /// `keyUsageValue`, `keyIdentifierValue`).
    value: []const u8,

    /// The extension types this module knows how to encode.
    pub const Kind = enum {
        /// `basicConstraints`
        basic_constraints,
        /// `keyUsage`
        key_usage,
        /// `extKeyUsage`
        ext_key_usage,
        /// `subjectKeyIdentifier`
        subject_key_identifier,
        /// `authorityKeyIdentifier`
        authority_key_identifier,
        /// `cRLNumber`
        crl_number,
        /// `subjectAltName` (see `subjectAltNameValue`)
        subject_alt_name,
    };

    /// The DER content octets of the extension OID.
    fn oidContent(kind: Kind) []const u8 {
        return switch (kind) {
            .basic_constraints => der.oidContent(oid_basic_constraints),
            .key_usage => der.oidContent(oid_key_usage),
            .ext_key_usage => der.oidContent(oid_ext_key_usage),
            .subject_key_identifier => der.oidContent(oid_subject_key_identifier),
            .authority_key_identifier => der.oidContent(oid_authority_key_identifier),
            .crl_number => der.oidContent(oid_crl_number),
            .subject_alt_name => der.oidContent(oid_subject_alt_name),
        };
    }
};

/// One entry of a `subjectAltName` extension.
pub const SubjectAltName = union(enum) {
    /// A DNS name: `dNSName` (`[2]` with IA5String content).
    dns: []const u8,
    /// An IP address in network byte order: `iPAddress` (`[7]`), 4 or 16
    /// octets.
    ip: []const u8,
};

/// Build the DER value of a `subjectAltName` extension (a `GeneralNames`
/// `SEQUENCE` of the given entries).
///
/// Errors: `InvalidInput` when `names` is empty, `InvalidLength` when an `ip`
/// entry is not 4 or 16 octets, `OutOfMemory`.
pub fn subjectAltNameValue(allocator: std.mem.Allocator, names: []const SubjectAltName) (std.mem.Allocator.Error || error{ InvalidInput, InvalidLength })![]u8 {
    if (names.len == 0) return error.InvalidInput;
    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    for (names) |name| switch (name) {
        .dns => |dns_name| try b.tlv(der.tag.contextPrimitive(2), dns_name),
        .ip => |ip| {
            if (ip.len != 4 and ip.len != 16) return error.InvalidLength;
            try b.tlv(der.tag.contextPrimitive(7), ip);
        },
    };
    try b.end(start, der.tag.sequence);
    return b.toOwnedSlice();
}

/// Build the DER value of a `subjectKeyIdentifier` / `authorityKeyIdentifier`
/// key identifier extension body (`OCTET STRING` of the 20-byte key id).
///
/// Errors: `OutOfMemory`.
pub fn keyIdentifierValue(allocator: std.mem.Allocator, key_id: []const u8) std.mem.Allocator.Error![]u8 {
    var b = der.Builder.init(allocator);
    defer b.deinit();
    try b.octetString(key_id);
    return b.toOwnedSlice();
}

/// Build the DER value of an `extKeyUsage` extension from a list of OIDs.
///
/// Only the two OIDs this module names (`oid_server_auth`, `oid_client_auth`)
/// are supported; pass `server_auth`/`client_auth` flags instead of strings so
/// the OID encoding stays at compile time.
///
/// Errors: `OutOfMemory`.
pub fn extKeyUsageValue(allocator: std.mem.Allocator, server_auth: bool, client_auth: bool) std.mem.Allocator.Error![]u8 {
    var b = der.Builder.init(allocator);
    defer b.deinit();
    const start = b.mark();
    if (server_auth) try b.oid(oid_server_auth);
    if (client_auth) try b.oid(oid_client_auth);
    try b.end(start, der.tag.sequence);
    return b.toOwnedSlice();
}

/// Builder for an X.509 v3 certificate signed with SM2-with-SM3.
pub const CertificateBuilder = struct {
    /// Allocator used for the temporary buffers and the result.
    allocator: std.mem.Allocator,
    /// Serial number as a big-endian magnitude (must not be empty).
    serial: []const u8,
    /// Issuer `Name` DER (see `encodeName`).
    issuer: []const u8,
    /// Subject `Name` DER.
    subject: []const u8,
    /// `notBefore` as a Unix timestamp.
    not_before: i64,
    /// `notAfter` as a Unix timestamp.
    not_after: i64,
    /// Extensions to include (may be empty).
    extensions: []const ExtensionInput = &.{},
    /// SM2 user identity used when signing. Defaults to the empty identity,
    /// which is what OpenSSL 3.x uses for X.509; pass `default_sm2_id` for
    /// GmSSL-style signatures.
    user_id: []const u8 = "",

    /// Encode and sign the certificate with `signer`.
    ///
    /// Errors: `InvalidInput` when the serial number is empty, `InvalidLength`
    /// when the signer's public key is not a valid SM2 point, plus the SM2
    /// signing errors and `OutOfMemory`.
    pub fn toDer(self: CertificateBuilder, io: std.Io, signer: kp.KeyPair) Error![]u8 {
        if (self.serial.len == 0) return error.InvalidInput;

        const public_key = signer.getPublicKeyUncompressed();

        var b = der.Builder.init(self.allocator);
        defer b.deinit();

        const cert = b.mark();
        const tbs_mark = b.mark();

        // version [0] EXPLICIT v3(2)
        {
            const inner = b.mark();
            try b.integerFromU64(2);
            const version_der = b.items()[inner..];
            try b.end(inner, der.tag.context(0));
            _ = version_der;
        }
        try b.integer(self.serial);
        try writeSm2AlgorithmIdentifier(&b);
        try b.rawBytes(self.issuer);

        // validity
        {
            const validity = b.mark();
            var buf: [15]u8 = undefined;
            try b.tlv(timeTag(self.not_before), der.formatTime(&buf, self.not_before));
            try b.tlv(timeTag(self.not_after), der.formatTime(&buf, self.not_after));
            try b.end(validity, der.tag.sequence);
        }

        try b.rawBytes(self.subject);

        // subjectPublicKeyInfo
        {
            const spki = try keys.encodePublicKeyDer(self.allocator, &public_key);
            defer self.allocator.free(spki);
            try b.rawBytes(spki);
        }

        // extensions [3] EXPLICIT SEQUENCE OF Extension
        if (self.extensions.len > 0) {
            const wrapper = b.mark();
            const list = b.mark();
            for (self.extensions) |ext| {
                const one = b.mark();
                try b.oidRaw(ExtensionInput.oidContent(ext.kind));
                if (ext.critical) try b.trueValue();
                try b.octetString(ext.value);
                try b.end(one, der.tag.sequence);
            }
            try b.end(list, der.tag.sequence);
            try b.end(wrapper, der.tag.context(3));
        }

        try b.end(tbs_mark, der.tag.sequence);

        // signature
        const tbs = b.items()[tbs_mark..];
        const sig = try signSm2(self.allocator, io, tbs, signer, self.user_id);
        defer self.allocator.free(sig);

        try writeSm2AlgorithmIdentifier(&b);
        try b.bitString(sig);

        try b.end(cert, der.tag.sequence);
        return b.toOwnedSlice();
    }

    /// Encode and sign the certificate, returning a PEM block
    /// (`-----BEGIN CERTIFICATE-----`).
    ///
    /// Errors: see `toDer`.
    pub fn toPem(self: CertificateBuilder, io: std.Io, signer: kp.KeyPair) Error![]u8 {
        const der_bytes = try self.toDer(io, signer);
        defer self.allocator.free(der_bytes);
        return pem.encode(self.allocator, pem_label_certificate, der_bytes);
    }
};

/// Builder for a PKCS#10 certificate request signed with SM2-with-SM3.
pub const CsrBuilder = struct {
    /// Allocator used for the temporary buffers and the result.
    allocator: std.mem.Allocator,
    /// Subject `Name` DER (see `encodeName`).
    subject: []const u8,
    /// Requested extensions (may be empty).
    extensions: []const ExtensionInput = &.{},
    /// SM2 user identity used when signing (see `CertificateBuilder.user_id`).
    user_id: []const u8 = "",

    /// Encode and sign the request with `requester`'s key.
    ///
    /// Errors: see `CertificateBuilder.toDer`.
    pub fn toDer(self: CsrBuilder, io: std.Io, requester: kp.KeyPair) Error![]u8 {
        const public_key = requester.getPublicKeyUncompressed();

        var b = der.Builder.init(self.allocator);
        defer b.deinit();

        const req = b.mark();
        const info = b.mark();

        try b.integerFromU64(0);
        try b.rawBytes(self.subject);
        {
            const spki = try keys.encodePublicKeyDer(self.allocator, &public_key);
            defer self.allocator.free(spki);
            try b.rawBytes(spki);
        }
        {
            const attrs = b.mark();
            if (self.extensions.len > 0) {
                const attr = b.mark();
                try b.oid("1.2.840.113549.1.9.14"); // extensionRequest
                const values = b.mark();
                const list = b.mark();
                for (self.extensions) |ext| {
                    const one = b.mark();
                    try b.oidRaw(ExtensionInput.oidContent(ext.kind));
                    if (ext.critical) try b.trueValue();
                    try b.octetString(ext.value);
                    try b.end(one, der.tag.sequence);
                }
                try b.end(list, der.tag.sequence);
                try b.end(values, der.tag.set);
                try b.end(attr, der.tag.sequence);
            }
            try b.end(attrs, der.tag.context(0));
        }

        try b.end(info, der.tag.sequence);

        const tbs = b.items()[info..];
        const sig = try signSm2(self.allocator, io, tbs, requester, self.user_id);
        defer self.allocator.free(sig);

        try writeSm2AlgorithmIdentifier(&b);
        try b.bitString(sig);

        try b.end(req, der.tag.sequence);
        return b.toOwnedSlice();
    }

    /// Encode and sign the request, returning a PEM block
    /// (`-----BEGIN CERTIFICATE REQUEST-----`).
    ///
    /// Errors: see `toDer`.
    pub fn toPem(self: CsrBuilder, io: std.Io, requester: kp.KeyPair) Error![]u8 {
        const der_bytes = try self.toDer(io, requester);
        defer self.allocator.free(der_bytes);
        return pem.encode(self.allocator, pem_label_request, der_bytes);
    }
};

fn timeTag(timestamp: i64) u8 {
    // UTCTime is used for 1950..2049, GeneralizedTime otherwise (RFC 5280).
    const year_2050 = 2_524_608_000;
    const year_1950 = -631_152_000;
    return if (timestamp >= year_1950 and timestamp < year_2050)
        der.tag.utc_time
    else
        der.tag.generalized_time;
}

fn writeSm2AlgorithmIdentifier(b: *der.Builder) std.mem.Allocator.Error!void {
    const start = b.mark();
    try b.oid(oid_sm2_with_sm3);
    try b.end(start, der.tag.sequence);
}

fn outerSignatureOid(alg: der.Element) der.DecodeError![]const u8 {
    var r = alg.reader();
    const oid = try r.nextContent(der.tag.oid);
    // SM2-with-SM3 takes no parameters; tolerate an explicit NULL.
    if (!r.atEnd()) {
        const params = try r.next();
        if (params.id != der.tag.null_value) return error.InvalidEncoding;
    }
    try r.finish();
    return oid;
}

fn signSm2(allocator: std.mem.Allocator, io: std.Io, message: []const u8, signer: kp.KeyPair, user_id: []const u8) Error![]u8 {
    const sig = signature.sign(io, message, signer.private_key, signer.public_key, .{ .user_id = user_id }) catch |err| switch (err) {
        error.InvalidLength => return error.InvalidLength,
        error.NonCanonical => return error.NonCanonical,
        // `d = n - 1`: a usable scalar, but it has no signing solution.
        error.InvalidKey => return error.InvalidKey,
    };
    return sig.toDER(allocator) catch return error.OutOfMemory;
}

fn publicKeyFromSec1(sec1: []const u8) Error!SM2 {
    return kp.publicKeyFromSec1(sec1) catch |err| switch (err) {
        error.InvalidEncoding => error.InvalidEncoding,
        error.NonCanonical => error.NonCanonical,
        error.NotSquare => error.NotSquare,
    };
}

/// Verify an SM2-with-SM3 signature under an explicit user identity.
fn verifySm2(message: []const u8, sig_der: []const u8, public_key_sec1: []const u8, user_id: []const u8) Error!bool {
    const public_key = try publicKeyFromSec1(public_key_sec1);
    const sig = signature.Signature.fromDER(sig_der) catch return false;
    return signature.verify(message, sig, public_key, .{ .user_id = user_id }) catch |err| switch (err) {
        error.InvalidLength => return error.InvalidLength,
        error.IdentityElement => return error.InvalidPoint,
    };
}

/// Verify accepting both identities seen in the wild: the empty identity
/// OpenSSL uses for X.509 and the SM2 default `1234567812345678`.
fn verifySm2AnyId(message: []const u8, sig_der: []const u8, public_key_sec1: []const u8) Error!bool {
    if (try verifySm2(message, sig_der, public_key_sec1, "")) return true;
    return verifySm2(message, sig_der, public_key_sec1, default_sm2_id);
}

fn serialEql(a: []const u8, b: []const u8) bool {
    var x = a;
    var y = b;
    while (x.len > 1 and x[0] == 0) x = x[1..];
    while (y.len > 1 and y[0] == 0) y = y[1..];
    return mem.eql(u8, x, y);
}

/// Express `part` — a sub-slice of `raw` — the way std addresses bytes:
/// `std.crypto.Certificate.Parsed` stores `{ start, end }` offsets into one
/// certificate buffer.
///
/// Errors: `InvalidEncoding` when `part` does not lie inside `raw`.
fn sliceIn(raw: []const u8, part: []const u8) Error!cert_der.Element.Slice {
    if (raw.len > std.math.maxInt(u32)) return error.InvalidEncoding;
    if (part.len == 0) return .empty;
    const base = @intFromPtr(raw.ptr);
    const start = @intFromPtr(part.ptr);
    if (start < base) return error.InvalidEncoding;
    const offset = start - base;
    if (offset > raw.len or part.len > raw.len - offset) return error.InvalidEncoding;
    return .{ .start = @intCast(offset), .end = @intCast(offset + part.len) };
}

/// Walk a `subjectAltName` value with the bounds-checked reader.
///
/// `std.crypto.Certificate.Parsed.verifyHostName` iterates the `GeneralName`
/// entries with `std.crypto.Certificate.der.Element.parse`, which takes the
/// length octets at face value; a malformed extension could therefore make it
/// index past the buffer. Checking the shape here first keeps std's walk in
/// bounds. An empty value means "no `subjectAltName`", which std treats as
/// "fall back to the common name".
///
/// Errors: `InvalidEncoding` when the value is not a `SEQUENCE` of well-formed
/// TLVs.
fn validateGeneralNames(value: []const u8) Error!void {
    if (value.len == 0) return;
    var r = der.Reader.init(value);
    const names = r.nextTag(der.tag.sequence) catch return error.InvalidEncoding;
    r.finish() catch return error.InvalidEncoding;
    var it = names.reader();
    while (!it.atEnd()) _ = it.next() catch return error.InvalidEncoding;
}
