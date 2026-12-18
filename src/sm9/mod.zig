//! SM9 (GM/T 0044-2016) standard implementation.

/// BN254 field and curve arithmetic.
pub const bn = @import("bn.zig");
/// The R-ate pairing on BN254.
pub const pairing = @import("pairing_bn.zig");
/// The SM9 standard API: key extraction, signature, encryption, key agreement.
pub const standard = @import("standard.zig");
/// SM9 hash functions `H1`, `H2`, `H` and the SM3-based KDF.
pub const hash = @import("hash.zig");

/// Signing master key pair (`ks`, `Ppubs-`... `Ppubs`).
pub const SignMaster = standard.SignMaster;
/// Encryption master key pair (`ke`, `Ppube`).
pub const EncryptMaster = standard.EncryptMaster;
/// An SM9 signature `(h, S)`.
pub const Signature = standard.Signature;
/// An SM9 ciphertext `(C1, C2, C3)`.
pub const Ciphertext = standard.Ciphertext;
/// Which side of the SM9 key-agreement exchange a caller is.
pub const KeyExchangeRole = standard.KeyExchangeRole;
