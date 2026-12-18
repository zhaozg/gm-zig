const std = @import("std");
const testing = std.testing;
const SM2 = @import("../sm2.zig");
const signature = SM2.signature;
const kp = @import("../sm2/keypair.zig");
const KeyPair = kp.KeyPair;

test "SM2 signature creation and verification" {
    const key_pair = try kp.generateKeyPair(testing.io);
    const message = "hello world";
    const options = signature.SignatureOptions{ .hash_type = .sm3 };

    // Create signature
    const sig = try signature.sign(testing.io, message, key_pair.private_key, key_pair.public_key, options);

    // Verify signature
    const is_valid = try signature.verify(message, sig, key_pair.public_key, options);
    try testing.expect(is_valid);

    // Test with wrong message
    const wrong_message = "hello world!";
    const is_invalid = try signature.verify(wrong_message, sig, key_pair.public_key, options);
    try testing.expect(!is_invalid);
}

test "SM2 signature with precomputed hash" {
    const key_pair = try kp.generateKeyPair(testing.io);
    const message_hash = @as([32]u8, @splat(0x01));
    const options = signature.SignatureOptions{ .hash_type = .precomputed };

    // Create signature
    const sig = try signature.sign(testing.io, &message_hash, key_pair.private_key, key_pair.public_key, options);

    // Verify signature
    const is_valid = try signature.verify(&message_hash, sig, key_pair.public_key, options);
    try testing.expect(is_valid);
}

test "SM2 signature serialization" {
    const io = testing.io;
    const allocator = testing.allocator;

    const key_pair = try kp.generateKeyPair(io);
    const message = "test message";
    const options = signature.SignatureOptions{};

    const sig = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, options);

    // Test raw bytes serialization
    const bytes = sig.toBytes();
    const sig2 = signature.Signature.fromBytes(bytes);

    try testing.expectEqualSlices(u8, &sig.r, &sig2.r);
    try testing.expectEqualSlices(u8, &sig.s, &sig2.s);

    // Test DER serialization
    const der_bytes = try sig.toDER(allocator);
    defer allocator.free(der_bytes);

    const signature3 = try signature.Signature.fromDER(der_bytes);
    try testing.expectEqualSlices(u8, &sig.r, &signature3.r);
    try testing.expectEqualSlices(u8, &sig.s, &signature3.s);
}

test "SM2 public key from coordinates" {
    const key_pair = try kp.generateKeyPair(testing.io);
    const coords = key_pair.getPublicKeyCoordinates();

    const reconstructed_key = try kp.publicKeyFromCoordinates(coords.x, coords.y);

    try testing.expect(key_pair.public_key.equivalent(reconstructed_key));
}

test "SM2 public key from SEC1" {
    const key_pair = try kp.generateKeyPair(testing.io);

    // Test uncompressed format
    const uncompressed = key_pair.getPublicKeyUncompressed();
    const key_from_uncompressed = try kp.publicKeyFromSec1(&uncompressed);
    try testing.expect(key_pair.public_key.equivalent(key_from_uncompressed));

    // Test compressed format
    const compressed = key_pair.getPublicKeyCompressed();
    const key_from_compressed = try kp.publicKeyFromSec1(&compressed);
    try testing.expect(key_pair.public_key.equivalent(key_from_compressed));
}

test "SM2 signature comprehensive tests" {
    const io = testing.io;
    const allocator = testing.allocator;

    // Test 1: Basic key generation
    const key_pair = try kp.generateKeyPair(testing.io);
    try key_pair.public_key.rejectIdentity();

    // Test 2: Key pair from private key
    const private_key = SM2.SM2.scalar.random(testing.io, .big);
    const key_pair2 = try KeyPair.fromPrivateKey(private_key);
    try testing.expect(std.mem.eql(u8, &key_pair2.private_key, &private_key));

    // Test 3: Basic signature and verification
    const message = "SM2 digital signature test";
    const options = signature.SignatureOptions{};

    const sig = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, options);
    const is_valid = try signature.verify(message, sig, key_pair.public_key, options);
    try testing.expect(is_valid);

    // Test 4: Signature with custom user ID
    const custom_options = signature.SignatureOptions{
        .user_id = "test@example.com",
        .hash_type = .sm3,
    };

    const sig_custom = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, custom_options);
    const is_valid_custom = try signature.verify(message, sig_custom, key_pair.public_key, custom_options);
    try testing.expect(is_valid_custom);

    // Test 5: Precomputed hash signature
    const hash_options = signature.SignatureOptions{ .hash_type = .precomputed };
    const message_hash = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78 }; // 32 bytes

    const sig_hash = try signature.sign(io, &message_hash, key_pair.private_key, key_pair.public_key, hash_options);
    const is_valid_hash = try signature.verify(&message_hash, sig_hash, key_pair.public_key, hash_options);
    try testing.expect(is_valid_hash);

    // Test 6: Wrong message should fail verification
    const wrong_message = "Wrong message";
    const is_invalid = try signature.verify(wrong_message, sig, key_pair.public_key, options);
    try testing.expect(!is_invalid);

    // Test 7: Public key serialization formats
    const uncompressed = key_pair.getPublicKeyUncompressed();
    try testing.expect(uncompressed[0] == 0x04);
    try testing.expect(uncompressed.len == 65);

    const compressed = key_pair.getPublicKeyCompressed();
    try testing.expect(compressed[0] == 0x02 or compressed[0] == 0x03);
    try testing.expect(compressed.len == 33);

    // Test 8: Public key coordinate extraction
    const coords = key_pair.getPublicKeyCoordinates();
    const reconstructed = try kp.publicKeyFromCoordinates(coords.x, coords.y);
    try testing.expect(key_pair.public_key.equivalent(reconstructed));

    // Test 9: Signature DER encoding/decoding
    const der_bytes = try sig.toDER(allocator);
    defer allocator.free(der_bytes);

    const sig_from_der = try signature.Signature.fromDER(der_bytes);
    try testing.expectEqualSlices(u8, &sig.r, &sig_from_der.r);
    try testing.expectEqualSlices(u8, &sig.s, &sig_from_der.s);

    // Test 10: Signature raw bytes serialization
    const raw_bytes = sig.toBytes();
    const sig_from_bytes = signature.Signature.fromBytes(raw_bytes);
    try testing.expectEqualSlices(u8, &sig.r, &sig_from_bytes.r);
    try testing.expectEqualSlices(u8, &sig.s, &sig_from_bytes.s);
}

test "SM2 signature error handling" {
    const key_pair = try kp.generateKeyPair(testing.io);
    const message = "test message";
    const options = signature.SignatureOptions{};

    // Test invalid precomputed hash length
    const invalid_hash = @as([16]u8, @splat(0x01)); // Wrong length
    const hash_options = signature.SignatureOptions{ .hash_type = .precomputed };

    try testing.expectError(error.InvalidLength, signature.sign(testing.io, &invalid_hash, key_pair.private_key, key_pair.public_key, hash_options));

    // Test signature verification with identity element should fail
    const identity_key = SM2.SM2.identityElement;
    const sig = try signature.sign(testing.io, message, key_pair.private_key, key_pair.public_key, options);

    try testing.expectError(error.IdentityElement, signature.verify(message, sig, identity_key, options));
}

test "SM2 signature compatibility" {
    // Test signature compatibility across different key pairs
    const key_pair1 = try kp.generateKeyPair(testing.io);
    const key_pair2 = try kp.generateKeyPair(testing.io);

    const message = "cross compatibility test";
    const options = signature.SignatureOptions{};

    // Sign with key_pair1
    const sig1 = try signature.sign(testing.io, message, key_pair1.private_key, key_pair1.public_key, options);

    // Should verify with key_pair1 public key
    const valid1 = try signature.verify(message, sig1, key_pair1.public_key, options);
    try testing.expect(valid1);

    // Should NOT verify with key_pair2 public key
    const invalid1 = try signature.verify(message, sig1, key_pair2.public_key, options);
    try testing.expect(!invalid1);
}

test "SM2 signature deterministic properties" {
    const io = testing.io;
    // Test that signatures are non-deterministic (due to random k)
    const key_pair = try kp.generateKeyPair(io);
    const message = "deterministic test";
    const options = signature.SignatureOptions{};

    const sig1 = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, options);
    const sig2 = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, options);

    // Signatures should be different (due to random k)
    const different = !std.mem.eql(u8, &sig1.r, &sig2.r) or !std.mem.eql(u8, &sig1.s, &sig2.s);
    try testing.expect(different);

    // But both should verify
    const valid1 = try signature.verify(message, sig1, key_pair.public_key, options);
    const valid2 = try signature.verify(message, sig2, key_pair.public_key, options);
    try testing.expect(valid1);
    try testing.expect(valid2);
}

test "SM2 signature large message handling" {
    const allocator = testing.allocator;

    const key_pair = try kp.generateKeyPair(testing.io);
    const options = signature.SignatureOptions{};

    // Test with large message (1MB)
    const large_message = try allocator.alloc(u8, 1024 * 1024);
    defer allocator.free(large_message);

    // Fill with pattern
    for (large_message, 0..) |*byte, i| {
        byte.* = @intCast(i & 0xFF);
    }

    const sig = try signature.sign(testing.io, large_message, key_pair.private_key, key_pair.public_key, options);
    const is_valid = try signature.verify(large_message, sig, key_pair.public_key, options);
    try testing.expect(is_valid);
}

// 基于算法源码样本数据的签名测试
// 使用算法源码中的标准私钥和消息进行签名验证
test "SM2 signature with algorithm source sample data" {
    const io = testing.io;

    // 算法源码标准测试向量中的私钥
    const std_private_key_hex = "3945208f7b2144b13f36e38ac6d39f0995889393692860b51a42fb81ef4df7c5b8";
    var std_private_key: [32]u8 = undefined;
    for (&std_private_key, 0..) |*b, i| {
        b.* = try std.fmt.parseInt(u8, std_private_key_hex[2 * i .. 2 * i + 2], 16);
    }

    // 从私钥派生公钥
    const key_pair = try KeyPair.fromPrivateKey(std_private_key);
    const message = "encryption standard";
    const options = signature.SignatureOptions{};

    // 签名
    const sig = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, options);

    // 验证签名
    const is_valid = try signature.verify(message, sig, key_pair.public_key, options);
    try testing.expect(is_valid);

    // 验证错误消息无法通过验证
    const wrong_message = "wrong message";
    const is_invalid = try signature.verify(wrong_message, sig, key_pair.public_key, options);
    try testing.expect(!is_invalid);
}

// 测试不同用户ID的签名
test "SM2 signature with various user IDs" {
    const io = testing.io;
    const key_pair = try kp.generateKeyPair(io);
    const message = "test message with user ID";

    // 测试默认用户ID
    const default_options = signature.SignatureOptions{};
    const sig_default = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, default_options);
    const valid_default = try signature.verify(message, sig_default, key_pair.public_key, default_options);
    try testing.expect(valid_default);

    // 测试自定义用户ID
    const custom_options = signature.SignatureOptions{
        .user_id = "custom_user_id_12345",
        .hash_type = .sm3,
    };
    const sig_custom = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, custom_options);
    const valid_custom = try signature.verify(message, sig_custom, key_pair.public_key, custom_options);
    try testing.expect(valid_custom);

    // 使用默认用户ID的签名不能使用自定义用户ID验证
    const invalid_custom = try signature.verify(message, sig_default, key_pair.public_key, custom_options);
    try testing.expect(!invalid_custom);
}

// 测试空消息签名
test "SM2 signature with empty message" {
    const io = testing.io;
    const key_pair = try kp.generateKeyPair(io);
    const message = "";
    const options = signature.SignatureOptions{};

    const sig = try signature.sign(io, message, key_pair.private_key, key_pair.public_key, options);
    const is_valid = try signature.verify(message, sig, key_pair.public_key, options);
    try testing.expect(is_valid);
}

// 测试二进制数据签名
test "SM2 signature with binary data" {
    const io = testing.io;
    const key_pair = try kp.generateKeyPair(io);
    const options = signature.SignatureOptions{};

    // 二进制数据
    const binary_data = [_]u8{ 0x00, 0xFF, 0xAA, 0x55, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 };

    const sig = try signature.sign(io, &binary_data, key_pair.private_key, key_pair.public_key, options);
    const is_valid = try signature.verify(&binary_data, sig, key_pair.public_key, options);
    try testing.expect(is_valid);
}

test "SM2 signature with a digest >= n" {
    const io = testing.io;
    const key_pair = try kp.generateKeyPair(io);
    const options = signature.SignatureOptions{ .hash_type = .precomputed };

    // A digest is uniform over 2^256, so it can exceed the group order (about
    // one in 2^32). GM/T 0003.2 reduces e mod n; 0xFF..FF is such a digest.
    const digest = @as([32]u8, @splat(0xFF));
    const Scalar = SM2.SM2.scalar.Scalar;
    const reduced = Scalar.reduce32(digest, .big).toBytes(.big);
    try testing.expect(!std.mem.eql(u8, &digest, &reduced));

    // reduce32 is `mod n`: for a 32-byte value that is one subtraction.
    var wide = @as([48]u8, @splat(0));
    @memcpy(wide[16..48], &digest);
    try testing.expectEqualSlices(u8, &reduced, &Scalar.fromBytes48(wide, .big).toBytes(.big));

    // A canonical digest must come back unchanged.
    const small = @as([32]u8, @splat(0x01));
    try testing.expectEqualSlices(u8, &small, &Scalar.reduce32(small, .big).toBytes(.big));

    // Signing accepts the out-of-range digest, and the signature checks out
    // against it and against its reduction alike (`e` is the same scalar).
    const sig = try signature.sign(io, &digest, key_pair.private_key, key_pair.public_key, options);
    try testing.expect(try signature.verify(&digest, sig, key_pair.public_key, options));
    try testing.expect(try signature.verify(&reduced, sig, key_pair.public_key, options));

    // Exactly n reduces to zero.
    var order: [32]u8 = undefined;
    std.mem.writeInt(u256, &order, SM2.SM2.scalar.field_order, .big);
    try testing.expect(Scalar.reduce32(order, .big).isZero());
}

test "SM2 Signer caches (1 + d)^-1" {
    const io = testing.io;
    const key_pair = try kp.generateKeyPair(io);
    const options = signature.SignatureOptions{};

    var signer = try signature.Signer.init(key_pair.private_key);

    const message = "signed through the cached key";
    const sig = try signer.sign(io, message, key_pair.public_key, options);
    try testing.expect(try signature.verify(message, sig, key_pair.public_key, options));
    try testing.expect(!try signature.verify("another message", sig, key_pair.public_key, options));

    // The cached scalar is `(1 + d)^-1`, the inverse `sign` recomputes.
    const Scalar = SM2.SM2.scalar.Scalar;
    const one_plus_d = Scalar.one.add(signer.d);
    try testing.expect(signer.one_plus_d_inverse.equivalent(one_plus_d.invert()));

    // Precomputed-digest mode works through the signer too.
    const digest = @as([32]u8, @splat(0x2a));
    const precomputed = signature.SignatureOptions{ .hash_type = .precomputed };
    const sig2 = try signer.sign(io, &digest, key_pair.public_key, precomputed);
    try testing.expect(try signature.verify(&digest, sig2, key_pair.public_key, precomputed));

    // zeroize wipes both secrets.
    signer.zeroize();
    try testing.expect(signer.d.isZero());
    try testing.expect(signer.one_plus_d_inverse.isZero());
}

test "SM2 signature rejects d = n - 1" {
    const io = testing.io;
    const Scalar = SM2.SM2.scalar.Scalar;
    // 1 + d = 0 mod n has no inverse: no signature exists for this key.
    const d = Scalar.zero.sub(Scalar.one).toBytes(.big);
    const public_key = try kp.publicKeyFromPrivateKey(d);

    try testing.expectError(error.InvalidKey, signature.sign(io, "m", d, public_key, .{}));
    try testing.expectError(error.InvalidKey, signature.Signer.init(d));
}

test "SM2 signature is the same for a Jacobian and an affine public key" {
    // `KeyPair` stores its public key in affine form; a point straight from
    // `mul` is Jacobian. Both must hash to the same Z_A, so a signature made
    // with one verifies under the other.
    const key_pair = try KeyPair.generate(testing.io);
    const jacobian = try SM2.SM2.basePoint.mul(key_pair.private_key, .big);
    try testing.expect(jacobian.z.equivalent(SM2.SM2.Fe.one) == false);

    const sig = try signature.sign(testing.io, "affine vs jacobian", key_pair.private_key, key_pair.public_key, .{});
    try testing.expect(try signature.verify("affine vs jacobian", sig, jacobian, .{}));
    try testing.expect(try signature.verify("affine vs jacobian", sig, key_pair.public_key, .{}));

    // The digest itself is form-independent.
    const pub_xy = key_pair.public_key.affineCoordinates();
    const jac_xy = jacobian.affineCoordinates();
    try testing.expect(pub_xy.x.equivalent(jac_xy.x) and pub_xy.y.equivalent(jac_xy.y));

    // Signing through a Signer (cached (1+d)^-1) gives a verifiable signature
    // with the normalised key too.
    var signer = try signature.Signer.init(key_pair.private_key);
    defer signer.deinit();
    const sig2 = try signer.sign(testing.io, "affine vs jacobian", key_pair.public_key, .{});
    try testing.expect(try signature.verify("affine vs jacobian", sig2, jacobian, .{}));
}
