const std = @import("std");
const kp = @import("../sm2/keypair.zig");
const KeyPair = kp.KeyPair;
const SM2 = @import("../sm2/group.zig").SM2;
const testing = std.testing;

test "SM2 key pair generation" {
    const key_pair = try kp.generateKeyPair(testing.io);

    // Verify public key is valid (not identity element)
    try key_pair.public_key.rejectIdentity();

    // Test serialization
    const uncompressed = key_pair.getPublicKeyUncompressed();
    try testing.expect(uncompressed[0] == 0x04); // Uncompressed marker

    const compressed = key_pair.getPublicKeyCompressed();
    try testing.expect(compressed[0] == 0x02 or compressed[0] == 0x03); // Compressed marker
}

test "SM2 key pair public key is stored in affine form" {
    // `KeyPair` normalises once (SM2.toAffine) so that the Z_A user hash of
    // every signature/verification, and SEC1 export, read the coordinates
    // without inverting again.
    const key_pair = try KeyPair.generate(testing.io);
    try testing.expect(key_pair.public_key.z.equivalent(SM2.Fe.one));

    const from_private = try KeyPair.fromPrivateKey(key_pair.private_key);
    try testing.expect(from_private.public_key.z.equivalent(SM2.Fe.one));

    const via_helper = try kp.publicKeyFromPrivateKey(key_pair.private_key);
    try testing.expect(via_helper.z.equivalent(SM2.Fe.one));
    try testing.expect(via_helper.equivalent(key_pair.public_key));

    // Two normalisations give the same point.
    try testing.expect(key_pair.public_key.toAffine().equivalent(key_pair.public_key));
}

test "SM2 toAffine keeps the point, the identity element and the base flag" {
    const base = SM2.basePoint;
    // The generator is already affine: unchanged, no inversion.
    const base_affine = base.toAffine();
    try testing.expect(base_affine.z.equivalent(SM2.Fe.one));
    try testing.expect(base_affine.is_base);
    try testing.expect(base_affine.equivalent(base));

    const identity = SM2.identityElement.toAffine();
    try testing.expect(identity.z.isZero());
    try testing.expect(identity.equivalent(SM2.identityElement));

    // A Jacobian point keeps its value and loses its projective scale.
    const secret: [32]u8 = @splat(3);
    const jacobian = try SM2.basePoint.mul(secret, .big);
    const affine = jacobian.toAffine();
    try testing.expect(affine.z.equivalent(SM2.Fe.one));
    try testing.expect(affine.equivalent(jacobian));

    // And the same coordinates as going through affineCoordinates.
    const xy = jacobian.affineCoordinates();
    try testing.expect(affine.x.equivalent(xy.x));
    try testing.expect(affine.y.equivalent(xy.y));
}
