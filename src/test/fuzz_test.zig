//! Fuzz harnesses built on `std.testing.fuzz` (the Zig 0.17 Smith API).
//!
//! In a normal `zig build test` run each harness only executes the embedded
//! corpus (plus an empty input), which makes this a deterministic smoke test.
//! Built and driven by the compiler's fuzzer (`zig test -ffuzz ...`) the same
//! harnesses explore generated inputs — the corpus seeds the fuzzer.
//!
//! The invariants are the ones that must hold for *every* input: the streaming
//! and one-shot SM3 agree, every SM4 mode round-trips, SM2 signatures verify
//! (and perturbed ones do not), SM2 encryption round-trips in both ciphertext
//! formats, and DER signature encoding round-trips.

const std = @import("std");
const testing = std.testing;

/// See `doc_examples_test.zig`: direct imports keep this file in the same
/// module as the rest of `src/test/`.
const gmlib = struct {
    pub const sm3 = @import("../sm3.zig");
    pub const sm4 = @import("../sm4.zig");
    pub const zuc = @import("../zuc.zig");
    pub const sm2 = @import("../sm2.zig");
    pub const secure = @import("../secure.zig");
    pub const der = @import("../der.zig");
    pub const pem = @import("../pem.zig");
};

fn fuzzSm3(_: void, smith: *testing.Smith) anyerror!void {
    var msg: [64]u8 = undefined;
    smith.bytesWithHash(&msg, 1);
    const len = smith.indexWithHash(msg.len + 1, 2);

    const one_shot = gmlib.sm3.hash(msg[0..len]);

    var hasher = gmlib.sm3.SM3.init(.{});
    if (len > 1) {
        const split = smith.indexWithHash(len, 3);
        hasher.update(msg[0..split]);
        hasher.update(msg[split..len]);
    } else {
        hasher.update(msg[0..len]);
    }
    const streamed = hasher.finalResult();

    try testing.expectEqualSlices(u8, &one_shot, &streamed);
}

fn fuzzSm4(_: void, smith: *testing.Smith) anyerror!void {
    var key: [16]u8 = undefined;
    var iv: [16]u8 = undefined;
    var plain: [64]u8 = undefined;
    smith.bytesWithHash(&key, 10);
    smith.bytesWithHash(&iv, 11);
    smith.bytesWithHash(&plain, 12);

    const blocks = smith.indexWithHash(5, 13); // 0..=4 blocks
    const len = blocks * 16;
    var cipher: [64]u8 = undefined;
    var back: [64]u8 = undefined;

    switch (smith.indexWithHash(4, 14)) {
        0 => {
            const ecb = gmlib.sm4.SM4_ECB.init(&key);
            ecb.encrypt(plain[0..len], cipher[0..len]);
            ecb.decrypt(cipher[0..len], back[0..len]);
        },
        1 => {
            var cbc = gmlib.sm4.SM4_CBC.init(&key, &iv);
            cbc.encrypt(plain[0..len], cipher[0..len]);
            cbc = gmlib.sm4.SM4_CBC.init(&key, &iv);
            cbc.decrypt(cipher[0..len], back[0..len]);
        },
        2 => {
            var ctr = gmlib.sm4.SM4_CTR.init(&key, &iv);
            ctr.encrypt(plain[0..len], cipher[0..len]);
            ctr = gmlib.sm4.SM4_CTR.init(&key, &iv);
            ctr.decrypt(cipher[0..len], back[0..len]);
        },
        else => {
            var nonce: [12]u8 = undefined;
            var aad: [8]u8 = undefined;
            smith.bytesWithHash(&nonce, 15);
            smith.bytesWithHash(&aad, 16);
            const gcm = gmlib.sm4.SM4_GCM.init(&key);
            var tag: [16]u8 = undefined;
            gcm.encrypt(&nonce, plain[0..len], &aad, cipher[0..len], &tag);
            try testing.expect(gcm.decrypt(&nonce, cipher[0..len], &aad, &tag, back[0..len]));
        },
    }

    try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);
}

fn fuzzZuc(_: void, smith: *testing.Smith) anyerror!void {
    var key: [16]u8 = undefined;
    var iv: [16]u8 = undefined;
    var plain: [40]u8 = undefined;
    smith.bytesWithHash(&key, 20);
    smith.bytesWithHash(&iv, 21);
    smith.bytesWithHash(&plain, 22);
    const len = smith.indexWithHash(plain.len + 1, 23);

    var cipher: [40]u8 = undefined;
    var back: [40]u8 = undefined;
    var enc = gmlib.zuc.ZUC.init(&key, &iv);
    defer enc.zeroize();
    enc.crypt(plain[0..len], cipher[0..len]);
    var dec = gmlib.zuc.ZUC.init(&key, &iv);
    defer dec.zeroize();
    dec.crypt(cipher[0..len], back[0..len]);
    try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);

    // The EIA3 tag must verify and must not verify after a single-bit flip.
    const mac = gmlib.zuc.ZUC.generateMACWithKey(&key, &iv, plain[0..len]);
    try testing.expect(gmlib.zuc.ZUC.verifyMACWithKey(&key, &iv, plain[0..len], mac));
    try testing.expect(!gmlib.zuc.ZUC.verifyMACWithKey(&key, &iv, plain[0..len], mac ^ 1));
}

fn fuzzSm2Sign(_: void, smith: *testing.Smith) anyerror!void {
    const io = testing.io;

    var msg: [32]u8 = undefined;
    smith.bytesWithHash(&msg, 30);
    const len = smith.indexWithHash(msg.len + 1, 31);
    const user_id_len = smith.indexWithHash(8, 32);
    var user_id: [8]u8 = undefined;
    smith.bytesWithHash(&user_id, 33);
    for (user_id[0..user_id_len]) |*b| {
        // Keep the user ID printable so it is meaningful in logs.
        b.* = 'a' + (b.* % 26);
    }

    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();

    const options = gmlib.sm2.signature.SignatureOptions{ .user_id = user_id[0..user_id_len] };
    const sig = try gmlib.sm2.signature.sign(io, msg[0..len], key_pair.private_key, key_pair.public_key, options);
    try testing.expect(try gmlib.sm2.signature.verify(msg[0..len], sig, key_pair.public_key, options));

    // A perturbed signature must be rejected.
    var bad = sig;
    const component = smith.indexWithHash(2, 34);
    const index = smith.indexWithHash(32, 35);
    if (component == 0) bad.r[index] ^= 0x01 else bad.s[index] ^= 0x01;
    try testing.expect(!try gmlib.sm2.signature.verify(msg[0..len], bad, key_pair.public_key, options));

    // A different user ID must not verify either.
    const other_options = gmlib.sm2.signature.SignatureOptions{ .user_id = "other-id" };
    try testing.expect(!try gmlib.sm2.signature.verify(msg[0..len], sig, key_pair.public_key, other_options));
}

fn fuzzSm2Encrypt(_: void, smith: *testing.Smith) anyerror!void {
    const io = testing.io;
    const allocator = testing.allocator;

    var msg: [48]u8 = undefined;
    smith.bytesWithHash(&msg, 40);
    const len = smith.indexWithHash(msg.len, 41) + 1; // 1..=48 (empty is rejected)

    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();

    const format: gmlib.sm2.encryption.CiphertextFormat =
        if (smith.boolWeightedWithHash(1, 1, 42)) .c1c3c2 else .c1c2c3;

    const ct = try gmlib.sm2.encryption.encrypt(io, allocator, msg[0..len], key_pair.public_key, format);
    defer ct.deinit(allocator);

    const pt = try gmlib.sm2.encryption.decrypt(allocator, ct, key_pair.private_key);
    defer {
        gmlib.secure.zero(pt);
        allocator.free(pt);
    }
    try testing.expectEqualSlices(u8, msg[0..len], pt);

    // Serialization round-trip.
    const encoded = try ct.toBytes(allocator);
    defer allocator.free(encoded);
    const parsed = try gmlib.sm2.encryption.Ciphertext.fromBytes(allocator, encoded, format);
    defer parsed.deinit(allocator);
    const pt2 = try gmlib.sm2.encryption.decrypt(allocator, parsed, key_pair.private_key);
    defer {
        gmlib.secure.zero(pt2);
        allocator.free(pt2);
    }
    try testing.expectEqualSlices(u8, msg[0..len], pt2);
}

fn fuzzDerSignature(_: void, smith: *testing.Smith) anyerror!void {
    const allocator = testing.allocator;

    var r: [32]u8 = undefined;
    var s: [32]u8 = undefined;
    smith.bytesWithHash(&r, 50);
    smith.bytesWithHash(&s, 51);

    const der = try gmlib.sm2.utils.encodeSignatureDER(allocator, r, s);
    defer allocator.free(der);
    const decoded = try gmlib.sm2.utils.decodeSignatureDER(der);
    try testing.expectEqualSlices(u8, &r, &decoded.r);
    try testing.expectEqualSlices(u8, &s, &decoded.s);
}

/// SM4 CCM, key wrap and CMAC round-trip for arbitrary keys and messages.
fn fuzzSm4Aead(_: void, smith: *testing.Smith) anyerror!void {
    var key: [16]u8 = undefined;
    var nonce: [12]u8 = undefined;
    var aad: [16]u8 = undefined;
    var plain: [48]u8 = undefined;
    smith.bytesWithHash(&key, 60);
    smith.bytesWithHash(&nonce, 61);
    smith.bytesWithHash(&aad, 62);
    smith.bytesWithHash(&plain, 63);
    const len = smith.indexWithHash(plain.len + 1, 64);
    const aad_len = smith.indexWithHash(aad.len + 1, 65);
    const tag_index = smith.indexWithHash(7, 66);
    const tag_len: u8 = @intCast(4 + 2 * tag_index);

    const ccm = gmlib.sm4.SM4_CCM.initWithTagLength(&key, tag_len);
    var ct: [48]u8 = undefined;
    var back: [48]u8 = undefined;
    var tag: [16]u8 = undefined;
    ccm.encrypt(&nonce, plain[0..len], aad[0..aad_len], &ct, tag[0..tag_len]);
    try testing.expect(ccm.decrypt(&nonce, ct[0..len], aad[0..aad_len], tag[0..tag_len], &back));
    try testing.expectEqualSlices(u8, plain[0..len], back[0..len]);

    // A flipped tag bit must be rejected.
    var bad_tag = tag;
    bad_tag[smith.indexWithHash(tag_len, 67)] ^= 0x01;
    try testing.expect(!ccm.decrypt(&nonce, ct[0..len], aad[0..aad_len], bad_tag[0..tag_len], &back));

    // Key wrap needs a multiple of 8 bytes and at least 16.
    const blocks = (len / 8) + 2;
    const plain_len = blocks * 8;
    var wrap_in: [64]u8 = undefined;
    smith.bytesWithHash(&wrap_in, 68);
    var wrapped: [72]u8 = undefined;
    var unwrapped: [64]u8 = undefined;
    const kw = gmlib.sm4.SM4_KW.init(&key);
    kw.wrap(wrap_in[0..plain_len], wrapped[0 .. plain_len + 8]);
    try testing.expect(kw.unwrap(wrapped[0 .. plain_len + 8], unwrapped[0..plain_len]));
    try testing.expectEqualSlices(u8, wrap_in[0..plain_len], unwrapped[0..plain_len]);

    // CMAC: streaming must equal one-shot.
    const cmac_one_shot = gmlib.sm4.cmac(&key, plain[0..len]);
    var ctx = gmlib.sm4.SM4_CMAC.init(&key);
    const split = smith.indexWithHash(len + 1, 69);
    ctx.update(plain[0..split]);
    ctx.update(plain[split..len]);
    try testing.expectEqualSlices(u8, &cmac_one_shot, &ctx.finalResult());
}

/// SM3 CMAC / HKDF / PBKDF2 / XOF must never crash and must stay consistent.
fn fuzzSm3Kdf(_: void, smith: *testing.Smith) anyerror!void {
    var key: [80]u8 = undefined;
    var msg: [96]u8 = undefined;
    var info: [16]u8 = undefined;
    smith.bytesWithHash(&key, 70);
    smith.bytesWithHash(&msg, 71);
    smith.bytesWithHash(&info, 72);
    const key_len = smith.indexWithHash(key.len + 1, 73);
    const msg_len = smith.indexWithHash(msg.len + 1, 74);
    const info_len = smith.indexWithHash(info.len + 1, 75);
    const iterations = smith.indexWithHash(4, 76) + 1;

    // CMAC: byte-at-a-time equals one-shot.
    const expected = gmlib.sm3.cmac(key[0..key_len], msg[0..msg_len]);
    var ctx = gmlib.sm3.CMAC.init(key[0..key_len]);
    defer ctx.zeroize();
    for (msg[0..msg_len]) |b| ctx.update(&[_]u8{b});
    try testing.expectEqualSlices(u8, &expected, &ctx.finalResult());

    // HKDF: expand in one go equals expanding through the allocating helper.
    const prk = gmlib.sm3.hkdfExtract(key[0..key_len], msg[0..msg_len]);
    var out: [48]u8 = undefined;
    const out_len = smith.indexWithHash(out.len, 77) + 1;
    try gmlib.sm3.hkdfExpand(&prk, info[0..info_len], out[0..out_len]);
    const alloc_out = try gmlib.sm3.hkdf(testing.allocator, key[0..key_len], msg[0..msg_len], info[0..info_len], out_len);
    defer testing.allocator.free(alloc_out);
    try testing.expectEqualSlices(u8, out[0..out_len], alloc_out);

    // PBKDF2 into a caller buffer equals the allocating form.
    var dk: [32]u8 = undefined;
    const dk_len = smith.indexWithHash(dk.len, 78) + 1;
    try gmlib.sm3.pbkdf2Into(key[0..key_len], msg[0..msg_len], iterations, dk[0..dk_len]);
    const alloc_dk = try gmlib.sm3.pbkdf2(testing.allocator, key[0..key_len], msg[0..msg_len], iterations, dk_len);
    defer testing.allocator.free(alloc_dk);
    try testing.expectEqualSlices(u8, dk[0..dk_len], alloc_dk);

    // XOF: chunked squeeze equals one-shot.
    var xof = gmlib.sm3.Xof.init(.{});
    xof.update(msg[0..msg_len]);
    var x_of: [40]u8 = undefined;
    xof.squeeze(&x_of);
    var xof2 = gmlib.sm3.Xof.init(.{});
    xof2.update(msg[0..msg_len]);
    var split_out: [40]u8 = undefined;
    const cut = smith.indexWithHash(x_of.len + 1, 79);
    xof2.squeeze(split_out[0..cut]);
    xof2.squeeze(split_out[cut..]);
    try testing.expectEqualSlices(u8, &x_of, &split_out);
}

/// DER/PEM parsers must reject malformed input instead of misbehaving, and
/// anything that parses must round-trip through our own encoder.
fn fuzzDerPem(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [96]u8 = undefined;
    smith.bytesWithHash(&buf, 80);
    const len = smith.indexWithHash(buf.len + 1, 81);
    const input = buf[0..len];

    // Certificate / CRL / CSR / key parsers: no crash, no leak, and if it
    // parses the signature check just reports false.
    if (gmlib.sm2.x509.Certificate.parse(input)) |cert| {
        // A malformed subjectAltName must be reported, never walked past the
        // end of the buffer (std's SAN iteration is unchecked).
        _ = cert.verifyHostName(input) catch {};
        _ = cert.verify(input) catch {};
    } else |_| {}
    _ = gmlib.sm2.x509.Crl.parse(input) catch {};
    _ = gmlib.sm2.x509.Csr.parse(input) catch {};

    var decoded = gmlib.sm2.keys.decodePrivateKeyDer(testing.allocator, input) catch null;
    if (decoded) |*d| d.deinit(testing.allocator);

    // PEM round-trip for arbitrary payloads.
    const text = try gmlib.pem.encode(testing.allocator, "TEST DATA", input);
    defer testing.allocator.free(text);
    var block = try gmlib.pem.decode(testing.allocator, text);
    defer block.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, input, block.der);

    // DER builder: wrapping arbitrary content in a SEQUENCE must parse back.
    var b = gmlib.der.Builder.init(testing.allocator);
    defer b.deinit();
    const start = b.mark();
    try b.octetString(input);
    try b.end(start, gmlib.der.tag.sequence);
    const encoded = try b.toOwnedSlice();
    defer testing.allocator.free(encoded);
    var r = gmlib.der.Reader.init(encoded);
    const seq = try r.nextTag(gmlib.der.tag.sequence);
    var inner = seq.reader();
    try testing.expectEqualSlices(u8, input, try inner.nextContent(gmlib.der.tag.octet_string));
}

// Corpus entries: (mostly) well-formed inputs that give the harnesses something
// more interesting than the all-zero default. They are fixed so that a normal
// `zig build test` run is deterministic.
const corpus_sm3 = [_][]const u8{
    "abc",
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnggg",
};

const corpus_sm4_input = [_][]const u8{
    // 16-byte key || 16-byte IV || message
    "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f" ++
        "\x0f\x0e\x0d\x0c\x0b\x0a\x09\x08\x07\x06\x05\x04\x03\x02\x01\x00" ++
        "0123456789abcdef0123456789abcdef",
    "\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6\xf5\xf4\xf3\xf2\xf1\xf0" ++
        "\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0\xd0\xe0\xf0\x00" ++
        "\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6\xf5\xf4\xf3\xf2\xf1\xf0",
};

const corpus_zuc = [_][]const u8{
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "zuc keystream message!",
    "\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00" ++
        "\x00\xff\xee\xdd\xcc\xbb\xaa\x99\x88\x77\x66\x55\x44\x33\x22\x11" ++
        "the quick brown fox",
};

const corpus_sm2 = [_][]const u8{
    "message for sm2",
    "another message, a bit longer than the previous one",
    "",
};

const corpus_der = [_][]const u8{
    "\x01\x02\x03\x04\x05\x06\x07\x08",
    "\x00\x80\x7f\xff\xff\xff\xff\xff\x00\x01",
};

test "fuzz: SM3 streaming equals one-shot" {
    try testing.fuzz({}, fuzzSm3, .{ .corpus = &corpus_sm3 });
}

test "fuzz: SM4 all modes round-trip" {
    try testing.fuzz({}, fuzzSm4, .{ .corpus = &corpus_sm4_input });
}

test "fuzz: ZUC keystream and EIA3 MAC round-trip" {
    try testing.fuzz({}, fuzzZuc, .{ .corpus = &corpus_zuc });
}

test "fuzz: SM2 sign/verify round-trip and rejection" {
    try testing.fuzz({}, fuzzSm2Sign, .{ .corpus = &corpus_sm2 });
}

test "fuzz: SM2 encrypt/decrypt round-trip" {
    try testing.fuzz({}, fuzzSm2Encrypt, .{ .corpus = &corpus_sm2 });
}

test "fuzz: DER signature encoding round-trip" {
    try testing.fuzz({}, fuzzDerSignature, .{ .corpus = &corpus_der });
}

test "fuzz: SM4 CCM / key wrap / CMAC round-trip" {
    try testing.fuzz({}, fuzzSm4Aead, .{ .corpus = &corpus_sm4_input });
}

test "fuzz: SM3 CMAC / HKDF / PBKDF2 / XOF" {
    try testing.fuzz({}, fuzzSm3Kdf, .{ .corpus = &corpus_sm3 });
}

test "fuzz: DER / PEM / X.509 parsers" {
    try testing.fuzz({}, fuzzDerPem, .{ .corpus = &corpus_der });
}
