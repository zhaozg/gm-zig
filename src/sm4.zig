//! SM4 block cipher and its modes of operation (GM/T 0002-2012).
//!
//! Modes: ECB, CBC, CTR, CFB, OFB, GCM, CCM and XTS, plus the key-wrap
//! construction `SM4_KW` (RFC 3394) and `SM4_CMAC` (SP 800-38B). Keys are 16
//! bytes (32 for XTS), blocks are 16 bytes.
//!
//! ```zig
//! const gmlib = @import("gmlib");
//!
//! const key = @as([16]u8, @splat(0x01));
//! var ecb = gmlib.sm4.SM4_ECB.init(&key);
//! var ciphertext: [16]u8 = undefined;
//! var plaintext: [16]u8 = undefined;
//! const block = @as([16]u8, @splat(0x42));
//! ecb.encrypt(&block, &ciphertext);
//! ecb.decrypt(&ciphertext, &plaintext);
//!
//! // AEAD (GCM): 12-byte nonce, 16-byte tag, returns false on tag mismatch.
//! const gcm = gmlib.sm4.SM4_GCM.init(&key);
//! const nonce = @as([12]u8, @splat(0));
//! var tag: [16]u8 = undefined;
//! var sealed: [5]u8 = undefined;
//! var opened: [5]u8 = undefined;
//! gcm.encrypt(&nonce, "hello", "aad", &sealed, &tag);
//! const ok = gcm.decrypt(&nonce, &sealed, "aad", &tag, &opened);
//!
//! // Authenticated modes report a bad tag / bad wrap by returning `false`.
//! const ccm = gmlib.sm4.SM4_CCM.init(&key);
//! var ccm_tag: [16]u8 = undefined;
//! var sealed_ccm: [16]u8 = undefined;
//! var opened_ccm: [16]u8 = undefined;
//! const nonce12 = @as([12]u8, @splat(0));
//! ccm.encrypt(&nonce12, &block, "aad", &sealed_ccm, &ccm_tag);
//! const ok_ccm = ccm.decrypt(&nonce12, &sealed_ccm, "aad", &ccm_tag, &opened_ccm);
//! ```
//!
//! Errors: none. The API is infallible; `SM4_GCM.decrypt`, `SM4_CCM.decrypt`
//! and `SM4_KW.unwrap` report failure by returning `false`. Input/output
//! lengths must obey the documented `assert`s (16-byte multiples for
//! ECB/CBC/XTS and 8-byte multiples for KW, equal lengths for CTR/CFB/OFB/GCM,
//! CCM messages are at most 2^24-1 bytes).

const std = @import("std");
const mem = std.mem;
const assert = std.debug.assert;
const builtin = @import("builtin");
const secure = @import("secure.zig");

// SM4 算法常量定义
const SM4_BLOCK_SIZE = 16; // 128-bit blocks
const SM4_KEY_SIZE = 16; // 128-bit keys
const ROUNDS = 32; // 32 rounds

/// Bytes of GHASH input multiplied per pass of `SM4_GCM.ghashMul` (16 bytes,
/// so 16/4 = 4 passes per block). Four tables of 256 entries = 16 KB, and
/// that is the trade: `init` builds 4 tables instead of 1 (+~1 us) and a
/// GHASH block costs 4 table lookups and 4 shifts instead of 16 lookups and
/// 16 reduction lookups.
const ghash_group = 4;

/// Blocks encrypted per interleaved pass of [`SM4.cryptBlocks`] (ECB, CTR,
/// XTS, GCM). Four is where the round function's load ports saturate: eight
/// measured the same (the sixteen state words plus the pointers already spill,
/// and the extra eight only add loads and stores), two was 1.65x against 2.1x.
const block_lanes = 4;

// SM4 S-Box (256-byte substitution table)
const SBOX = [256]u8{
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
};

// Fixed parameters (FK)
const FK = [4]u32{
    0xA3B1_BAC6,
    0x56AA_3350,
    0x677D_9197,
    0xB270_22DC,
};

// Round constants (CK)
const CK = [32]u32{
    0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
    0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
    0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
    0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
    0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
    0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
    0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
    0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279,
};

// Rotate left helper function (inline for performance)
inline fn rotl(x: u32, n: u5) u32 {
    return (x << n) | (x >> @as(u5, @intCast(@as(u6, 32) - n)));
}

// Compile-time T-table initialization
// T0[v] = L(S(v) || 0 || 0 || 0)
// T1[v] = L(0 || S(v) || 0 || 0)
// T2[v] = L(0 || 0 || S(v) || 0)
// T3[v] = L(0 || 0 || 0 || S(v))
fn computeTTable(comptime byte_position: u2) [256]u32 {
    @setEvalBranchQuota(10000);
    var table: [256]u32 = undefined;

    const shift_amount: u5 = comptime switch (byte_position) {
        0 => 24,
        1 => 16,
        2 => 8,
        3 => 0,
    };

    for (0..256) |i| {
        const sbox_val = @as(u32, SBOX[i]);

        // Place S-box value in the correct byte position
        const b: u32 = sbox_val << shift_amount;

        // Apply linear transformation L
        table[i] = b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24);
    }

    return table;
}

// Precomputed T-tables at compile time for optimal performance
const T0: [256]u32 = computeTTable(0); // Byte 0 (most significant)
const T1: [256]u32 = computeTTable(1); // Byte 1
const T2: [256]u32 = computeTTable(2); // Byte 2
const T3: [256]u32 = computeTTable(3); // Byte 3 (least significant)

/// SM4 block cipher (GM/T 0002-2012).
///
/// Public API errors: none. Mode functions are infallible and check their
/// preconditions with `std.debug.assert` (a debug-mode panic); in release
/// modes the caller is responsible for passing block-aligned inputs and
/// outputs of at least the input length.
pub const SM4 = struct {
    rk: [ROUNDS]u32, // Round keys

    /// Initialize SM4 context with key (optimized key schedule)
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8) SM4 {
        var ctx: SM4 = undefined;
        var k: [4]u32 = undefined;

        // Load key as big-endian words
        k[0] = std.mem.readInt(u32, key[0..4], .big) ^ FK[0];
        k[1] = std.mem.readInt(u32, key[4..8], .big) ^ FK[1];
        k[2] = std.mem.readInt(u32, key[8..12], .big) ^ FK[2];
        k[3] = std.mem.readInt(u32, key[12..16], .big) ^ FK[3];

        // Generate round keys with unrolled key schedule
        comptime var i = 0;
        inline while (i < ROUNDS) : (i += 1) {
            const idx0 = i % 4;
            const idx1 = (i + 1) % 4;
            const idx2 = (i + 2) % 4;
            const idx3 = (i + 3) % 4;
            const x = k[idx1] ^ k[idx2] ^ k[idx3] ^ CK[i];
            const t = l_prime(tau(x));
            ctx.rk[i] = k[idx0] ^ t;
            k[idx0] = ctx.rk[i];
        }

        return ctx;
    }

    /// Encrypt single 128-bit block with unrolled loop
    ///
    /// Errors: none.
    pub fn encryptBlock(ctx: *const SM4, input: *const [SM4_BLOCK_SIZE]u8, output: *[SM4_BLOCK_SIZE]u8) void {
        var x0 = std.mem.readInt(u32, input[0..4], .big);
        var x1 = std.mem.readInt(u32, input[4..8], .big);
        var x2 = std.mem.readInt(u32, input[8..12], .big);
        var x3 = std.mem.readInt(u32, input[12..16], .big);

        // Unrolled 32 rounds for maximum performance
        comptime var i = 0;
        inline while (i < ROUNDS) : (i += 1) {
            const tmp = round(x0, x1, x2, x3, ctx.rk[i]);
            x0 = x1;
            x1 = x2;
            x2 = x3;
            x3 = tmp;
        }

        std.mem.writeInt(u32, output[0..4], x3, .big);
        std.mem.writeInt(u32, output[4..8], x2, .big);
        std.mem.writeInt(u32, output[8..12], x1, .big);
        std.mem.writeInt(u32, output[12..16], x0, .big);
    }

    /// Encrypt or decrypt [`block_lanes`] blocks at once, the round chains
    /// interleaved.
    ///
    /// A round is `t = x1 ^ x2 ^ x3 ^ rk`, four T-table loads from the bytes
    /// of `t`, and the XOR of their sum into `x0` — so the loads of a round
    /// depend on the result of the previous one and a single block is a long
    /// dependency chain that leaves the load ports idle half the time (98 ns
    /// per block, ~11 cycles per round, of which the load latency is 5).
    /// Running four blocks over the same round keys lets the four chains
    /// overlap: the loads of block `l` issue while block `l + 1` is still
    /// waiting for its own. (Two lanes give 1.65x on 64 KB, four 2.1x; eight
    /// is no better — the sixteen state words plus the pointers already spill.)
    /// The round keys are shared, so the T-table footprint (4 KB) does not
    /// grow.
    ///
    /// `input` and `output` are `block_lanes` consecutive 16-byte blocks; they
    /// may overlap or be equal (all words are loaded before any store).
    ///
    /// Errors: none.
    fn cryptBlocks(ctx: *const SM4, comptime decrypt: bool, input: [*]const u8, output: [*]u8) void {
        var w: [block_lanes][4]u32 = undefined;
        inline for (0..block_lanes) |l| {
            const p = input + l * SM4_BLOCK_SIZE;
            w[l][0] = mem.readInt(u32, p[0..4], .big);
            w[l][1] = mem.readInt(u32, p[4..8], .big);
            w[l][2] = mem.readInt(u32, p[8..12], .big);
            w[l][3] = mem.readInt(u32, p[12..16], .big);
        }

        comptime var r = 0;
        inline while (r < ROUNDS) : (r += 1) {
            const rk = if (decrypt) ctx.rk[ROUNDS - 1 - r] else ctx.rk[r];
            inline for (0..block_lanes) |l| {
                const tmp = round(w[l][0], w[l][1], w[l][2], w[l][3], rk);
                w[l][0] = w[l][1];
                w[l][1] = w[l][2];
                w[l][2] = w[l][3];
                w[l][3] = tmp;
            }
        }

        inline for (0..block_lanes) |l| {
            const p = output + l * SM4_BLOCK_SIZE;
            mem.writeInt(u32, p[0..4], w[l][3], .big);
            mem.writeInt(u32, p[4..8], w[l][2], .big);
            mem.writeInt(u32, p[8..12], w[l][1], .big);
            mem.writeInt(u32, p[12..16], w[l][0], .big);
        }
    }

    /// Overwrite the expanded round keys with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *SM4) void {
        secure.zeroValue([ROUNDS]u32, &self.rk);
    }

    /// Decrypt single 128-bit block with unrolled loop
    ///
    /// Errors: none.
    pub fn decryptBlock(ctx: *const SM4, input: *const [SM4_BLOCK_SIZE]u8, output: *[SM4_BLOCK_SIZE]u8) void {
        var x0 = std.mem.readInt(u32, input[0..4], .big);
        var x1 = std.mem.readInt(u32, input[4..8], .big);
        var x2 = std.mem.readInt(u32, input[8..12], .big);
        var x3 = std.mem.readInt(u32, input[12..16], .big);

        // Unrolled 32 rounds for maximum performance
        comptime var i = 0;
        inline while (i < ROUNDS) : (i += 1) {
            const tmp = round(x0, x1, x2, x3, ctx.rk[ROUNDS - 1 - i]);
            x0 = x1;
            x1 = x2;
            x2 = x3;
            x3 = tmp;
        }

        std.mem.writeInt(u32, output[0..4], x3, .big);
        std.mem.writeInt(u32, output[4..8], x2, .big);
        std.mem.writeInt(u32, output[8..12], x1, .big);
        std.mem.writeInt(u32, output[12..16], x0, .big);
    }

    inline fn l_prime(b: u32) u32 {
        return b ^ rotl(b, 13) ^ rotl(b, 23);
    }

    // Optimized round function using T-tables (inline for performance)
    inline fn round(x0: u32, x1: u32, x2: u32, x3: u32, rk: u32) u32 {
        const t = x1 ^ x2 ^ x3 ^ rk;

        // Extract bytes and use T-table lookup
        const b0 = @as(u8, @truncate(t >> 24));
        const b1 = @as(u8, @truncate(t >> 16));
        const b2 = @as(u8, @truncate(t >> 8));
        const b3 = @as(u8, @truncate(t));

        // L(τ(t)) = T0[b0] ⊕ T1[b1] ⊕ T2[b2] ⊕ T3[b3]
        return x0 ^ (T0[b0] ^ T1[b1] ^ T2[b2] ^ T3[b3]);
    }

    // Nonlinear transformation τ (S-box substitution)
    inline fn tau(a: u32) u32 {
        return (@as(u32, SBOX[@as(u8, @truncate(a >> 24))]) << 24) |
            (@as(u32, SBOX[@as(u8, @truncate(a >> 16))]) << 16) |
            (@as(u32, SBOX[@as(u8, @truncate(a >> 8))]) << 8) |
            (@as(u32, SBOX[@as(u8, @truncate(a))]));
    }

    // Linear transformation L
    fn l_transform(b: u32) u32 {
        return b ^
            rotl(b, 2) ^
            rotl(b, 10) ^
            rotl(b, 18) ^
            rotl(b, 24);
    }
};

/// SM4 in CBC mode.
///
/// Errors: none. `encrypt`/`decrypt` panic in debug mode when the input is not
/// block-aligned or the output is smaller than the input.
pub const SM4_CBC = struct {
    sm4: SM4,
    iv: [SM4_BLOCK_SIZE]u8,

    /// Initialize a CBC context with key and IV.
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8, iv: *const [SM4_BLOCK_SIZE]u8) SM4_CBC {
        return .{
            .sm4 = SM4.init(key),
            .iv = iv.*,
        };
    }

    /// Encrypt `input` into `output` and update the stored IV.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *SM4_CBC, input: []const u8, output: []u8) void {
        assert(input.len % SM4_BLOCK_SIZE == 0);
        assert(output.len >= input.len);

        var iv = self.iv;
        var xored: [SM4_BLOCK_SIZE]u8 = undefined;
        defer secure.zero(&xored);
        var i: usize = 0;
        while (i < input.len) : (i += SM4_BLOCK_SIZE) {
            const block = input[i .. i + SM4_BLOCK_SIZE];

            // XOR with IV or previous ciphertext
            for (0..SM4_BLOCK_SIZE) |j| {
                xored[j] = block[j] ^ iv[j];
            }

            self.sm4.encryptBlock(&xored, @as(*[16]u8, @ptrCast(output[i..].ptr)));
            iv = @as(*[16]u8, @ptrCast(output[i..].ptr)).*;
        }

        // 更新IV为最后一个密文块
        @memcpy(&self.iv, output[output.len - SM4_BLOCK_SIZE ..][0..SM4_BLOCK_SIZE]);
    }

    /// Decrypt `input` into `output` and update the stored IV.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn decrypt(self: *SM4_CBC, input: []const u8, output: []u8) void {
        assert(input.len % SM4_BLOCK_SIZE == 0);
        assert(output.len >= input.len);

        var next_iv: [SM4_BLOCK_SIZE]u8 = undefined;
        var iv = self.iv;
        var decrypted: [SM4_BLOCK_SIZE]u8 = undefined;
        defer secure.zero(&decrypted);
        var i: usize = 0;
        while (i < input.len) : (i += SM4_BLOCK_SIZE) {
            const ciphertext = input[i .. i + SM4_BLOCK_SIZE];

            // 保存下一个IV
            @memcpy(&next_iv, ciphertext[0..SM4_BLOCK_SIZE]);

            self.sm4.decryptBlock(@as(*const [16]u8, @ptrCast(ciphertext.ptr)), &decrypted);

            // XOR with IV or previous ciphertext
            for (0..SM4_BLOCK_SIZE) |j| {
                output[i + j] = decrypted[j] ^ iv[j];
            }

            // 更新IV
            iv = next_iv;
        }

        // 更新IV为最后一个密文块
        @memcpy(&self.iv, &next_iv);
    }
};

/// SM4 in ECB mode.
///
/// Errors: none. `encrypt`/`decrypt` panic in debug mode when the input is not
/// block-aligned or the output is smaller than the input.
pub const SM4_ECB = struct {
    sm4: SM4,

    /// Initialize an ECB context with key.
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8) SM4_ECB {
        return .{
            .sm4 = SM4.init(key),
        };
    }

    /// Encrypt `input` into `output`.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *const SM4_ECB, input: []const u8, output: []u8) void {
        assert(input.len % SM4_BLOCK_SIZE == 0);
        assert(output.len >= input.len);

        var i: usize = 0;
        while (i + block_lanes * SM4_BLOCK_SIZE <= input.len) : (i += block_lanes * SM4_BLOCK_SIZE) {
            SM4.cryptBlocks(&self.sm4, false, input[i..].ptr, output[i..].ptr);
        }
        while (i < input.len) : (i += SM4_BLOCK_SIZE) {
            const block = input[i .. i + SM4_BLOCK_SIZE];
            self.sm4.encryptBlock(@as(*const [16]u8, @ptrCast(block.ptr)), @as(*[16]u8, @ptrCast(output[i..].ptr)));
        }
    }

    /// Decrypt `input` into `output`.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn decrypt(self: *const SM4_ECB, input: []const u8, output: []u8) void {
        assert(input.len % SM4_BLOCK_SIZE == 0);
        assert(output.len >= input.len);

        var i: usize = 0;
        while (i + block_lanes * SM4_BLOCK_SIZE <= input.len) : (i += block_lanes * SM4_BLOCK_SIZE) {
            SM4.cryptBlocks(&self.sm4, true, input[i..].ptr, output[i..].ptr);
        }
        while (i < input.len) : (i += SM4_BLOCK_SIZE) {
            const block = input[i .. i + SM4_BLOCK_SIZE];
            self.sm4.decryptBlock(@as(*const [16]u8, @ptrCast(block.ptr)), @as(*[16]u8, @ptrCast(output[i..].ptr)));
        }
    }
};

/// SM4 in CTR mode.
///
/// Errors: none. `encrypt`/`decrypt` panic in debug mode when the output is
/// smaller than the input.
pub const SM4_CTR = struct {
    sm4: SM4,
    counter: [SM4_BLOCK_SIZE]u8,

    /// Initialize a CTR context with key and initial counter block.
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8, nonce: *const [SM4_BLOCK_SIZE]u8) SM4_CTR {
        return .{
            .sm4 = SM4.init(key),
            .counter = nonce.*,
        };
    }

    /// Increment the counter block as a big-endian integer.
    ///
    /// Errors: none.
    pub fn incrementCounter(counter: *[SM4_BLOCK_SIZE]u8) void {
        var i: usize = SM4_BLOCK_SIZE;
        while (i > 0) {
            i -= 1;
            counter[i] +%= 1;
            if (counter[i] != 0) break;
        }
    }

    /// Encrypt `input` into `output`, advancing the counter.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *SM4_CTR, input: []const u8, output: []u8) void {
        ctrXor(.full, &self.sm4, &self.counter, input, output);
    }

    /// Decrypt `input` into `output` (identical to `encrypt`).
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn decrypt(self: *SM4_CTR, input: []const u8, output: []u8) void {
        // CTR mode encryption and decryption are the same
        self.encrypt(input, output);
    }
};

/// How the counter block is stepped in counter mode: `full` adds one to the
/// whole 128-bit big-endian integer ([`SM4_CTR`]), `inc32` adds one to the
/// rightmost 32 bits only and wraps there (GCM's inc32, SP 800-38D).
const CounterMode = enum { full, inc32 };

/// Add one to the rightmost 32 bits of `counter` (SP 800-38D's inc32).
fn inc32(counter: *[SM4_BLOCK_SIZE]u8) void {
    const v = mem.readInt(u32, counter[12..16], .big) +% 1;
    mem.writeInt(u32, counter[12..16], v, .big);
}

inline fn advanceCounter(comptime mode: CounterMode, counter: *[SM4_BLOCK_SIZE]u8) void {
    switch (mode) {
        .inc32 => inc32(counter),
        .full => SM4_CTR.incrementCounter(counter),
    }
}

/// `out = a ^ b` over `n` bytes (`n` a multiple of 8, here one
/// `block_lanes` batch). The operands are read through `align(1)` pointers
/// because `out` may be the same memory as `a` or `b`; the whole vector is
/// loaded before it is stored, so the overlap is harmless.
inline fn xorBatch(comptime n: usize, a: [*]const u8, b: [*]const u8, out: [*]u8) void {
    const V = @Vector(n / 8, u64);
    const av: *align(1) const V = @ptrCast(a);
    const bv: *align(1) const V = @ptrCast(b);
    const ov: *align(1) V = @ptrCast(out);
    ov.* = av.* ^ bv.*;
}

/// XOR `input` with the counter-mode keystream of `sm4`, writing `output` and
/// advancing `counter` past the blocks that were consumed.
///
/// [`block_lanes`] counter blocks are encrypted per step through
/// [`SM4.cryptBlocks`] and the resulting `block_lanes * 16` bytes of keystream
/// are XORed in one vector operation. A short last block falls back to one
/// block and a byte-wise XOR.
///
/// Errors: none. Panics in debug mode when `output.len < input.len`.
fn ctrXor(comptime mode: CounterMode, sm4: *const SM4, counter: *[SM4_BLOCK_SIZE]u8, input: []const u8, output: []u8) void {
    assert(output.len >= input.len);

    const batch = block_lanes * SM4_BLOCK_SIZE;
    var ctrs: [batch]u8 = undefined;
    var ks: [batch]u8 = undefined;
    defer secure.zero(&ks);

    var i: usize = 0;
    while (i + batch <= input.len) : (i += batch) {
        var ctr: [SM4_BLOCK_SIZE]u8 = counter.*;
        inline for (0..block_lanes) |l| {
            @memcpy(ctrs[l * SM4_BLOCK_SIZE ..][0..SM4_BLOCK_SIZE], &ctr);
            advanceCounter(mode, &ctr);
        }
        counter.* = ctr;

        SM4.cryptBlocks(sm4, false, ctrs[0..].ptr, ks[0..].ptr);
        xorBatch(batch, input.ptr + i, ks[0..].ptr, output.ptr + i);
    }

    var ks1: [SM4_BLOCK_SIZE]u8 = undefined;
    defer secure.zero(&ks1);
    while (i < input.len) {
        sm4.encryptBlock(counter, &ks1);
        advanceCounter(mode, counter);
        const n = @min(SM4_BLOCK_SIZE, input.len - i);
        for (0..n) |j| output[i + j] = input[i + j] ^ ks1[j];
        i += n;
    }
}

/// SM4 in GCM mode (Galois/Counter Mode, SP 800-38D).
///
/// The GHASH multiplication is a Shoup table over `H = E_K(0)`, built in
/// `init`: field elements are kept as `u128` with integer bit `j` the
/// coefficient of `x^j` of the *bit-reversed* block (GCM reads the leading bit
/// of a block as the constant term), so multiplication by `x` is a left shift
/// with `0x87` folded in on carry. `ghash_group` bytes are multiplied at a
/// time: `ghash_group` table lookups and one shift, instead of a table lookup
/// and a reduction lookup per byte. All of this stays portable Zig — no
/// CLMUL.
///
/// Errors: none. `encrypt` panics in debug mode when the output is smaller
/// than the plaintext; `decrypt` returns `false` for a bad tag and leaves the
/// plaintext buffer untouched in that case.
pub const SM4_GCM = struct {
    sm4: SM4,
    /// Hash subkey `H = E_K(0)` in the polynomial representation used by
    /// `ghashMul` (bit `j` = coefficient of `x^j`).
    h: u128,
    /// `table[j][b]` is the contribution of the `j`-th byte of a
    /// `ghash_group`-byte slice of the register: `b · H · x^(8*(ghash_group-1-j))`,
    /// with bit `j` of `b` the coefficient of `x^j`. Bytes are read most
    /// significant first, so `table[ghash_group - 1]` is the unshifted `b·H`.
    table: [ghash_group][256]u128,

    /// Initialize a GCM context with key (computes `H = E_K(0)` and the
    /// GHASH tables).
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8) SM4_GCM {
        const sm4_ctx = SM4.init(key);
        var h_bytes: [SM4_BLOCK_SIZE]u8 = @splat(0);
        sm4_ctx.encryptBlock(&h_bytes, &h_bytes);
        const h = blockToPoly(&h_bytes);

        // base[b] = b·H for the least significant byte of a group: bit j of b
        // contributes x^j·H.
        var base: [256]u128 = @splat(0);
        base[1] = h;
        var k: usize = 1;
        while (k < 8) : (k += 1) {
            base[@as(usize, 1) << @intCast(k)] = mulX(base[@as(usize, 1) << @intCast(k - 1)]);
        }
        for (1..256) |b| {
            if (b & (b - 1) == 0) continue; // single-bit entries are set above
            base[b] = base[b & (b - 1)] ^ base[b & (~b + 1)];
        }

        // The earlier a byte sits in the group, the further it is shifted:
        // table[ghash_group-1] = base, table[j] = base·x^(8*(ghash_group-1-j)).
        var table: [ghash_group][256]u128 = undefined;
        for (0..256) |b| {
            var v = base[b];
            inline for (0..ghash_group) |j| {
                table[ghash_group - 1 - j][b] = v;
                v = shiftX(8, v);
            }
        }

        return .{
            .sm4 = sm4_ctx,
            .h = h,
            .table = table,
        };
    }

    /// `v · x^n` in the polynomial representation, for `n ≤ 32`: shift, and
    /// fold the `n` bits that fall off the top back into the low bits with
    /// `x^128 = x^7 + x^2 + x + 1`. The folded part is `top · 0x87` without
    /// carries, which is three shifts and three XORs of the `n`-bit `top`.
    inline fn shiftX(comptime n: usize, v: u128) u128 {
        const top: u128 = v >> (128 - n);
        const folded: u128 = (top << 7) ^ (top << 2) ^ (top << 1) ^ top;
        return (v << @as(u7, @intCast(n))) ^ folded;
    }

    /// Multiply `v` by `x` in GF(2^128) (bit `j` is the coefficient of `x^j`).
    inline fn mulX(v: u128) u128 {
        return shiftX(1, v);
    }

    /// Map a 16-byte GCM block to the polynomial representation: GCM reads
    /// the most significant bit of the block as the coefficient of `x^0`.
    fn blockToPoly(block: *const [16]u8) u128 {
        return @bitReverse(mem.readInt(u128, block, .big));
    }

    /// Inverse of `blockToPoly`.
    fn polyToBlock(v: u128, out: *[16]u8) void {
        mem.writeInt(u128, out, @bitReverse(v), .big);
    }

    /// `y · H` with the `ghash_group`-byte Shoup tables: one pass over the
    /// register, most significant byte first, with the shift and the table
    /// lookups of a group independent of each other.
    fn ghashMul(self: *const SM4_GCM, y: u128) u128 {
        var z: u128 = 0;
        comptime var g: usize = 0;
        inline while (g < 16 / ghash_group) : (g += 1) {
            var part: u128 = 0;
            inline for (0..ghash_group) |j| {
                const shift: u7 = @intCast(120 - 8 * (g * ghash_group + j));
                const byte: u8 = @truncate(y >> shift);
                part ^= self.table[j][byte];
            }
            z = shiftX(8 * ghash_group, z) ^ part;
        }
        return z;
    }

    /// Absorb `data` (zero-padded to whole blocks) into the GHASH accumulator.
    fn ghashUpdate(self: *const SM4_GCM, acc: u128, data: []const u8) u128 {
        var y = acc;
        var i: usize = 0;
        while (i + SM4_BLOCK_SIZE <= data.len) : (i += SM4_BLOCK_SIZE) {
            y = self.ghashMul(y ^ blockToPoly(data[i..][0..SM4_BLOCK_SIZE]));
        }
        if (i < data.len) {
            var block: [SM4_BLOCK_SIZE]u8 = @splat(0);
            const n = data.len - i;
            @memcpy(block[0..n], data[i..][0..n]);
            y = self.ghashMul(y ^ blockToPoly(&block));
        }
        return y;
    }

    /// GHASH over `additional_data` and `ciphertext` plus the length block,
    /// returning the 16-byte `S` value (before the `E_K(J_0)` mask).
    fn ghashFinal(self: *const SM4_GCM, additional_data: []const u8, ciphertext: []const u8) [16]u8 {
        var y: u128 = 0;
        y = self.ghashUpdate(y, additional_data);
        y = self.ghashUpdate(y, ciphertext);

        var len_block: [16]u8 = undefined;
        mem.writeInt(u64, len_block[0..8], @as(u64, additional_data.len) * 8, .big);
        mem.writeInt(u64, len_block[8..16], @as(u64, ciphertext.len) * 8, .big);
        y = self.ghashMul(y ^ blockToPoly(&len_block));

        var out: [16]u8 = undefined;
        polyToBlock(y, &out);
        return out;
    }

    /// Encrypt `plaintext` and authenticate `additional_data`, writing the
    /// ciphertext to `ciphertext` and the 128-bit tag to `tag`.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *const SM4_GCM, nonce: *const [12]u8, plaintext: []const u8, additional_data: []const u8, ciphertext: []u8, tag: *[16]u8) void {
        assert(ciphertext.len >= plaintext.len);

        // J_0 = nonce || 0x00000001 masks the tag; the data blocks use
        // inc32(J_0), inc32^2(J_0), ...
        var counter: [16]u8 = @splat(0);
        @memcpy(counter[0..12], nonce);
        counter[15] = 1;

        var ctr_counter = counter;
        inc32(&ctr_counter);
        ctrXor(.inc32, &self.sm4, &ctr_counter, plaintext, ciphertext);

        // Tag: GHASH(H, A, C) XOR E(K, J_0)
        const s = self.ghashFinal(additional_data, ciphertext[0..plaintext.len]);
        var y0_encrypted: [16]u8 = undefined;
        self.sm4.encryptBlock(&counter, &y0_encrypted);
        for (0..16) |j| {
            tag[j] = s[j] ^ y0_encrypted[j];
        }
    }

    /// Verify `tag` and, only on success, decrypt `ciphertext` into
    /// `plaintext`. The tag comparison is constant-time.
    ///
    /// Errors: none. Returns `false` when authentication fails (the plaintext
    /// buffer is left untouched).
    pub fn decrypt(self: *const SM4_GCM, nonce: *const [12]u8, ciphertext: []const u8, additional_data: []const u8, tag: *const [16]u8, plaintext: []u8) bool {
        assert(plaintext.len >= ciphertext.len);

        var counter: [16]u8 = @splat(0);
        @memcpy(counter[0..12], nonce);
        counter[15] = 1;

        const s = self.ghashFinal(additional_data, ciphertext);
        var y0_encrypted: [16]u8 = undefined;
        self.sm4.encryptBlock(&counter, &y0_encrypted);

        var computed_tag: [16]u8 = undefined;
        for (0..16) |j| {
            computed_tag[j] = s[j] ^ y0_encrypted[j];
        }

        // Constant-time comparison; a mismatch is a failed authentication and
        // the caller gets nothing back, so the branch may be a cold one.
        if (!secure.constantTimeEqual(&computed_tag, tag)) {
            @branchHint(.cold);
            return false;
        }

        var ctr_counter = counter;
        inc32(&ctr_counter);
        ctrXor(.inc32, &self.sm4, &ctr_counter, ciphertext, plaintext);
        return true;
    }
};

/// SM4 in XTS mode (XEX-based tweaked codebook with ciphertext stealing,
/// here restricted to whole blocks).
///
/// Errors: none. `encrypt`/`decrypt` panic in debug mode unless the data is a
/// non-empty multiple of the block size and `output.len >= input.len`.
pub const SM4_XTS = struct {
    sm4_1: SM4, // For tweak encryption
    sm4_2: SM4, // For data encryption

    /// Initialize an XTS context from a 32-byte split key.
    ///
    /// Errors: none.
    pub fn init(key: *const [32]u8) SM4_XTS {
        var key1: [16]u8 = undefined;
        var key2: [16]u8 = undefined;
        @memcpy(&key1, key[0..16]);
        @memcpy(&key2, key[16..32]);

        return .{
            .sm4_1 = SM4.init(&key1),
            .sm4_2 = SM4.init(&key2),
        };
    }

    fn multiplyAlpha(tweak: *[16]u8) void {
        var carry: u8 = 0;
        var i: usize = 0;
        while (i < 16) : (i += 1) {
            const new_carry = tweak[i] >> 7;
            tweak[i] = (tweak[i] << 1) | carry;
            carry = new_carry;
        }
        if (carry != 0) {
            tweak[0] ^= 0x87;
        }
    }

    /// Encrypt `input` into `output` using `tweak_value` as the tweak.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *const SM4_XTS, tweak_value: u64, input: []const u8, output: []u8) void {
        assert(input.len >= SM4_BLOCK_SIZE);
        assert(output.len >= input.len);
        assert(input.len % SM4_BLOCK_SIZE == 0);

        // Initialize tweak
        var tweak: [16]u8 = @as([16]u8, @splat(0));
        std.mem.writeInt(u64, tweak[0..8], tweak_value, .little);
        self.sm4_1.encryptBlock(&tweak, &tweak);

        const batch = block_lanes * SM4_BLOCK_SIZE;
        var tweaks: [batch]u8 = undefined;
        var buf: [batch]u8 = undefined;
        defer secure.zero(&buf);
        var i: usize = 0;
        // The tweaks follow each other (multiplyAlpha), but the block
        // encryptions under them are independent, so `block_lanes` of them go
        // through one interleaved pass.
        while (i + batch <= input.len) : (i += batch) {
            inline for (0..block_lanes) |l| {
                @memcpy(tweaks[l * SM4_BLOCK_SIZE ..][0..SM4_BLOCK_SIZE], &tweak);
                multiplyAlpha(&tweak);
            }
            xorBatch(batch, input.ptr + i, tweaks[0..].ptr, buf[0..].ptr);
            SM4.cryptBlocks(&self.sm4_2, false, buf[0..].ptr, buf[0..].ptr);
            xorBatch(batch, buf[0..].ptr, tweaks[0..].ptr, output.ptr + i);
        }

        var block: [16]u8 = undefined;
        defer secure.zero(&block);
        while (i < input.len) : (i += SM4_BLOCK_SIZE) {
            @memcpy(&block, input[i .. i + 16]);

            // XOR with tweak
            for (0..16) |j| {
                block[j] ^= tweak[j];
            }

            // Encrypt
            self.sm4_2.encryptBlock(&block, &block);

            // XOR with tweak again
            for (0..16) |j| {
                output[i + j] = block[j] ^ tweak[j];
            }

            // Multiply tweak by alpha for next block
            multiplyAlpha(&tweak);
        }
    }

    /// Decrypt `input` into `output` using `tweak_value` as the tweak.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn decrypt(self: *const SM4_XTS, tweak_value: u64, input: []const u8, output: []u8) void {
        assert(input.len >= SM4_BLOCK_SIZE);
        assert(output.len >= input.len);
        assert(input.len % SM4_BLOCK_SIZE == 0);

        // Initialize tweak
        var tweak: [16]u8 = @as([16]u8, @splat(0));
        std.mem.writeInt(u64, tweak[0..8], tweak_value, .little);
        self.sm4_1.encryptBlock(&tweak, &tweak);

        const batch = block_lanes * SM4_BLOCK_SIZE;
        var tweaks: [batch]u8 = undefined;
        var buf: [batch]u8 = undefined;
        defer secure.zero(&buf);
        var i: usize = 0;
        // The tweaks follow each other (multiplyAlpha), but the block
        // encryptions under them are independent, so `block_lanes` of them go
        // through one interleaved pass.
        while (i + batch <= input.len) : (i += batch) {
            inline for (0..block_lanes) |l| {
                @memcpy(tweaks[l * SM4_BLOCK_SIZE ..][0..SM4_BLOCK_SIZE], &tweak);
                multiplyAlpha(&tweak);
            }
            xorBatch(batch, input.ptr + i, tweaks[0..].ptr, buf[0..].ptr);
            SM4.cryptBlocks(&self.sm4_2, true, buf[0..].ptr, buf[0..].ptr);
            xorBatch(batch, buf[0..].ptr, tweaks[0..].ptr, output.ptr + i);
        }

        var block: [16]u8 = undefined;
        defer secure.zero(&block);
        while (i < input.len) : (i += SM4_BLOCK_SIZE) {
            @memcpy(&block, input[i .. i + 16]);

            // XOR with tweak
            for (0..16) |j| {
                block[j] ^= tweak[j];
            }

            // Decrypt
            self.sm4_2.decryptBlock(&block, &block);

            // XOR with tweak again
            for (0..16) |j| {
                output[i + j] = block[j] ^ tweak[j];
            }

            // Multiply tweak by alpha for next block
            multiplyAlpha(&tweak);
        }
    }
};

/// SM4 in CFB mode (128-bit Cipher Feedback, SP 800-38A).
///
/// Any input length is accepted (the final block may be partial) and the
/// feedback register is shifted ciphertext, zero-padded for a partial block;
/// this matches `openssl enc -sm4-cfb`.
///
/// Errors: none. `encrypt`/`decrypt` panic in debug mode when the output is
/// smaller than the input.
pub const SM4_CFB = struct {
    sm4: SM4,
    iv: [SM4_BLOCK_SIZE]u8,

    /// Initialize a CFB context with key and IV.
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8, iv: *const [SM4_BLOCK_SIZE]u8) SM4_CFB {
        return .{
            .sm4 = SM4.init(key),
            .iv = iv.*,
        };
    }

    /// Encrypt `input` into `output` and update the feedback register.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *SM4_CFB, input: []const u8, output: []u8) void {
        assert(output.len >= input.len);

        var keystream: [SM4_BLOCK_SIZE]u8 = undefined;
        defer secure.zero(&keystream);
        var i: usize = 0;
        while (i < input.len) {
            self.sm4.encryptBlock(&self.iv, &keystream);
            const n = @min(SM4_BLOCK_SIZE, input.len - i);
            for (0..n) |j| {
                output[i + j] = input[i + j] ^ keystream[j];
            }
            self.feedback(output[i..][0..n]);
            i += n;
        }
    }

    /// Decrypt `input` into `output` and update the feedback register.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn decrypt(self: *SM4_CFB, input: []const u8, output: []u8) void {
        assert(output.len >= input.len);

        var keystream: [SM4_BLOCK_SIZE]u8 = undefined;
        defer secure.zero(&keystream);
        var i: usize = 0;
        while (i < input.len) {
            self.sm4.encryptBlock(&self.iv, &keystream);
            const n = @min(SM4_BLOCK_SIZE, input.len - i);
            for (0..n) |j| {
                output[i + j] = input[i + j] ^ keystream[j];
            }
            // In decryption the feedback is the ciphertext, i.e. the input.
            self.feedback(input[i..][0..n]);
            i += n;
        }
    }

    fn feedback(self: *SM4_CFB, ciphertext: []const u8) void {
        @memcpy(self.iv[0..ciphertext.len], ciphertext);
        @memset(self.iv[ciphertext.len..], 0);
    }
};

/// SM4 in OFB mode (128-bit Output Feedback, SP 800-38A).
///
/// The keystream is generated by repeatedly encrypting the output block, so
/// encryption and decryption are the same operation and any input length is
/// accepted. The stream state is kept across calls, which makes the context
/// usable as a streaming keystream generator.
///
/// Errors: none. `encrypt`/`decrypt` panic in debug mode when the output is
/// smaller than the input.
pub const SM4_OFB = struct {
    sm4: SM4,
    /// Current output block `O_j = E_K(O_{j-1})`, `O_0 = IV`.
    block: [SM4_BLOCK_SIZE]u8,
    /// Bytes of `block` already consumed.
    used: u8,

    /// Initialize an OFB context with key and IV (`O_1 = E_K(IV)`).
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8, iv: *const [SM4_BLOCK_SIZE]u8) SM4_OFB {
        const sm4_ctx = SM4.init(key);
        var block: [SM4_BLOCK_SIZE]u8 = iv.*;
        sm4_ctx.encryptBlock(&block, &block);
        return .{
            .sm4 = sm4_ctx,
            .block = block,
            .used = 0,
        };
    }

    /// XOR `input` with the next keystream bytes, writing `output`.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *SM4_OFB, input: []const u8, output: []u8) void {
        assert(output.len >= input.len);

        for (input, 0..) |b, i| {
            if (self.used == SM4_BLOCK_SIZE) {
                self.sm4.encryptBlock(&self.block, &self.block);
                self.used = 0;
            }
            output[i] = b ^ self.block[self.used];
            self.used += 1;
        }
    }

    /// Decrypt `input` into `output` (identical to `encrypt`).
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn decrypt(self: *SM4_OFB, input: []const u8, output: []u8) void {
        self.encrypt(input, output);
    }
};

/// SM4 in CCM mode (Counter with CBC-MAC, RFC 3610).
///
/// The nonce is 12 bytes (`L = 3`, so messages are limited to 2^24-1 bytes)
/// and the tag length is fixed per context: 16 bytes by default, or 4/6/8/10/
/// 12/14 bytes with `initWithTagLength`.
///
/// Errors: none. `encrypt`/`decrypt` panic in debug mode when the output or
/// tag buffer is too small or the nonce/length preconditions are violated;
/// `decrypt` returns `false` on a tag mismatch and leaves the plaintext buffer
/// untouched.
pub const SM4_CCM = struct {
    sm4: SM4,
    tag_len: u8,

    /// Initialize a CCM context with key and the full 16-byte tag.
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8) SM4_CCM {
        return .{
            .sm4 = SM4.init(key),
            .tag_len = 16,
        };
    }

    /// Initialize a CCM context with key and an explicit tag length.
    ///
    /// Errors: none. Panics in debug mode unless `tag_len` is one of 4, 6, 8,
    /// 10, 12, 14 or 16.
    pub fn initWithTagLength(key: *const [SM4_KEY_SIZE]u8, tag_len: u8) SM4_CCM {
        assert(tag_len >= 4 and tag_len <= 16 and tag_len % 2 == 0);
        return .{
            .sm4 = SM4.init(key),
            .tag_len = tag_len,
        };
    }

    const Mac = struct {
        sm4: SM4,
        x: [SM4_BLOCK_SIZE]u8,
        buf: [SM4_BLOCK_SIZE]u8,
        buf_len: u8,

        fn init(sm4: SM4) Mac {
            return .{
                .sm4 = sm4,
                .x = @splat(0),
                .buf = undefined,
                .buf_len = 0,
            };
        }

        fn compress(self: *Mac) void {
            var tmp: [SM4_BLOCK_SIZE]u8 = undefined;
            for (0..SM4_BLOCK_SIZE) |i| tmp[i] = self.x[i] ^ self.buf[i];
            self.sm4.encryptBlock(&tmp, &self.x);
        }

        fn write(self: *Mac, data: []const u8) void {
            var rest = data;
            while (rest.len > 0) {
                const n = @min(SM4_BLOCK_SIZE - self.buf_len, rest.len);
                @memcpy(self.buf[self.buf_len..][0..n], rest[0..n]);
                self.buf_len += @intCast(n);
                rest = rest[n..];
                if (self.buf_len == SM4_BLOCK_SIZE) {
                    self.compress();
                    self.buf_len = 0;
                }
            }
        }

        /// Zero-pad the pending partial block and compress it.
        fn pad(self: *Mac) void {
            if (self.buf_len == 0) return;
            @memset(self.buf[self.buf_len..], 0);
            self.compress();
            self.buf_len = 0;
        }

        fn finish(self: *Mac) [SM4_BLOCK_SIZE]u8 {
            self.pad();
            return self.x;
        }
    };

    /// `A_i = (L - 1) || nonce || i` with a 3-byte counter (`L = 3`).
    fn counterBlock(nonce: *const [12]u8, i: u32) [SM4_BLOCK_SIZE]u8 {
        var a: [SM4_BLOCK_SIZE]u8 = undefined;
        a[0] = 2; // L - 1
        @memcpy(a[1..13], nonce);
        a[13] = @truncate(i >> 16);
        a[14] = @truncate(i >> 8);
        a[15] = @truncate(i);
        return a;
    }

    /// `B_0 = flags || nonce || l(m)`.
    fn b0(self: *const SM4_CCM, nonce: *const [12]u8, msg_len: usize, aad_len: usize) [SM4_BLOCK_SIZE]u8 {
        var b: [SM4_BLOCK_SIZE]u8 = undefined;
        b[0] = (if (aad_len > 0) @as(u8, 0x40) else @as(u8, 0)) |
            @as(u8, (self.tag_len - 2) / 2) << 3 |
            2; // L - 1
        @memcpy(b[1..13], nonce);
        b[13] = @truncate(msg_len >> 16);
        b[14] = @truncate(msg_len >> 8);
        b[15] = @truncate(msg_len);
        return b;
    }

    /// Feed `additional_data` with its length prefix and zero-pad the block.
    fn writeAad(mac: *Mac, additional_data: []const u8) void {
        if (additional_data.len == 0) return;
        if (additional_data.len < 0xFF00) {
            var len_bytes: [2]u8 = undefined;
            mem.writeInt(u16, &len_bytes, @intCast(additional_data.len), .big);
            mac.write(&len_bytes);
        } else {
            var len_bytes: [6]u8 = undefined;
            mem.writeInt(u16, len_bytes[0..2], 0xFFFE, .big);
            mem.writeInt(u32, len_bytes[2..6], @intCast(additional_data.len), .big);
            mac.write(&len_bytes);
        }
        mac.write(additional_data);
        mac.pad();
    }

    /// Encrypt `plaintext`, authenticate `additional_data` and write the
    /// ciphertext plus a `tag.len == self.tag_len` tag.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn encrypt(self: *const SM4_CCM, nonce: *const [12]u8, plaintext: []const u8, additional_data: []const u8, ciphertext: []u8, tag: []u8) void {
        assert(ciphertext.len >= plaintext.len);
        assert(tag.len == self.tag_len);
        assert(plaintext.len <= 0xFF_FFFF);

        // CTR encryption
        var i: usize = 0;
        var block_index: u32 = 1;
        var keystream: [SM4_BLOCK_SIZE]u8 = undefined;
        defer secure.zero(&keystream);
        while (i < plaintext.len) : (block_index += 1) {
            const a = counterBlock(nonce, block_index);
            self.sm4.encryptBlock(&a, &keystream);
            const n = @min(SM4_BLOCK_SIZE, plaintext.len - i);
            for (0..n) |j| {
                ciphertext[i + j] = plaintext[i + j] ^ keystream[j];
            }
            i += n;
        }

        // CBC-MAC over the plaintext
        var mac = Mac.init(self.sm4);
        const b_0 = self.b0(nonce, plaintext.len, additional_data.len);
        mac.write(&b_0);
        writeAad(&mac, additional_data);
        mac.write(plaintext);
        const x = mac.finish();

        // T = MSB_t(X) XOR MSB_t(S_0)
        var s0: [SM4_BLOCK_SIZE]u8 = undefined;
        self.sm4.encryptBlock(&counterBlock(nonce, 0), &s0);
        for (0..self.tag_len) |j| tag[j] = x[j] ^ s0[j];
    }

    /// Verify `tag` and, only on success, decrypt `ciphertext` into
    /// `plaintext`. The tag comparison is constant-time.
    ///
    /// Errors: none. Returns `false` when authentication fails (the plaintext
    /// buffer is left untouched).
    pub fn decrypt(self: *const SM4_CCM, nonce: *const [12]u8, ciphertext: []const u8, additional_data: []const u8, tag: []const u8, plaintext: []u8) bool {
        assert(plaintext.len >= ciphertext.len);
        assert(tag.len == self.tag_len);
        assert(ciphertext.len <= 0xFF_FFFF);

        // Recompute the MAC from the ciphertext: the plaintext block is
        // C_i XOR S_i, so the tag can be checked without writing anything to
        // the caller's buffer first.
        var mac = Mac.init(self.sm4);
        const b_0 = self.b0(nonce, ciphertext.len, additional_data.len);
        mac.write(&b_0);
        writeAad(&mac, additional_data);

        var i: usize = 0;
        var block_index: u32 = 1;
        var keystream: [SM4_BLOCK_SIZE]u8 = undefined;
        defer secure.zero(&keystream);
        while (i < ciphertext.len) : (block_index += 1) {
            const a = counterBlock(nonce, block_index);
            self.sm4.encryptBlock(&a, &keystream);
            const n = @min(SM4_BLOCK_SIZE, ciphertext.len - i);
            var block: [SM4_BLOCK_SIZE]u8 = @splat(0);
            for (0..n) |j| block[j] = ciphertext[i + j] ^ keystream[j];
            mac.write(block[0..n]);
            i += n;
        }
        const x = mac.finish();

        var s0: [SM4_BLOCK_SIZE]u8 = undefined;
        self.sm4.encryptBlock(&counterBlock(nonce, 0), &s0);

        var computed: [SM4_BLOCK_SIZE]u8 = undefined;
        for (0..self.tag_len) |j| computed[j] = x[j] ^ s0[j];
        if (!secure.constantTimeEqual(computed[0..self.tag_len], tag[0..self.tag_len])) {
            @branchHint(.cold);
            return false;
        }

        // Tag is good: decrypt with the counter mode keystream.
        i = 0;
        block_index = 1;
        while (i < ciphertext.len) : (block_index += 1) {
            const a = counterBlock(nonce, block_index);
            self.sm4.encryptBlock(&a, &keystream);
            const n = @min(SM4_BLOCK_SIZE, ciphertext.len - i);
            for (0..n) |j| {
                plaintext[i + j] = ciphertext[i + j] ^ keystream[j];
            }
            i += n;
        }
        return true;
    }
};

/// SM4 Key Wrap (RFC 3394) — the 128-bit key-encryption-KEK construction used
/// by CMS/PKCS#11 style key wrapping, with SM4 as the block cipher.
///
/// Errors: none. `wrap`/`unwrap` panic in debug mode unless the input is a
/// multiple of 8 bytes (`>= 16` for `wrap`, `>= 24` for `unwrap`); `unwrap`
/// returns `false` when the integrity check fails and then leaves the output
/// buffer zeroed.
pub const SM4_KW = struct {
    sm4: SM4,

    /// The RFC 3394 default initial value `0xA6A6A6A6A6A6A6A6`.
    pub const iv = [8]u8{ 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };

    /// Initialize a key-wrap context with the key-encryption key.
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8) SM4_KW {
        return .{ .sm4 = SM4.init(key) };
    }

    /// Wrap `plaintext` (a multiple of 8 bytes, at least 16) into
    /// `ciphertext`, which receives `plaintext.len + 8` bytes.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn wrap(self: *const SM4_KW, plaintext: []const u8, ciphertext: []u8) void {
        assert(plaintext.len % 8 == 0 and plaintext.len >= 16);
        assert(ciphertext.len >= plaintext.len + 8);

        const n = plaintext.len / 8;
        @memcpy(ciphertext[8..][0..plaintext.len], plaintext);

        var a: [8]u8 = iv;
        var block: [16]u8 = undefined;
        defer secure.zero(&block);
        var j: usize = 0;
        while (j < 6) : (j += 1) {
            var i: usize = 0;
            while (i < n) : (i += 1) {
                @memcpy(block[0..8], &a);
                @memcpy(block[8..16], ciphertext[8 + i * 8 ..][0..8]);
                self.sm4.encryptBlock(&block, &block);
                const t: u64 = @as(u64, n * j) + i + 1;
                mem.writeInt(u64, block[0..8], mem.readInt(u64, block[0..8], .big) ^ t, .big);
                a = block[0..8].*;
                @memcpy(ciphertext[8 + i * 8 ..][0..8], block[8..16]);
            }
        }
        @memcpy(ciphertext[0..8], &a);
    }

    /// Unwrap `ciphertext` (a multiple of 8 bytes, at least 24) into
    /// `plaintext`, which receives `ciphertext.len - 8` bytes.
    ///
    /// Returns `false` when the RFC 3394 integrity check fails; the output
    /// buffer is zeroed in that case.
    ///
    /// Errors: none (see the struct-level note on preconditions).
    pub fn unwrap(self: *const SM4_KW, ciphertext: []const u8, plaintext: []u8) bool {
        assert(ciphertext.len % 8 == 0 and ciphertext.len >= 24);
        assert(plaintext.len >= ciphertext.len - 8);

        const n = ciphertext.len / 8 - 1;
        @memcpy(plaintext[0 .. n * 8], ciphertext[8..]);

        var a: [8]u8 = ciphertext[0..8].*;
        var block: [16]u8 = undefined;
        defer secure.zero(&block);
        var j: usize = 6;
        while (j > 0) {
            j -= 1;
            var i: usize = n;
            while (i > 0) {
                i -= 1;
                const t: u64 = @as(u64, n * j) + i + 1;
                @memcpy(block[0..8], &a);
                mem.writeInt(u64, block[0..8], mem.readInt(u64, block[0..8], .big) ^ t, .big);
                @memcpy(block[8..16], plaintext[i * 8 ..][0..8]);
                self.sm4.decryptBlock(&block, &block);
                a = block[0..8].*;
                @memcpy(plaintext[i * 8 ..][0..8], block[8..16]);
            }
        }

        if (!secure.constantTimeEqual(&a, &iv)) {
            @branchHint(.cold);
            secure.zero(plaintext[0 .. n * 8]);
            return false;
        }
        return true;
    }
};

/// SM4-CMAC (NIST SP 800-38B with SM4 as the block cipher).
///
/// This is the interoperable CMAC (`openssl mac -cipher SM4-CBC CMAC`); the
/// SM3-based analogue lives in `sm3.CMAC`.
///
/// ```zig
/// const tag = gmlib.sm4.cmac(key, "message");
/// ```
///
/// Errors: none.
pub const SM4_CMAC = struct {
    const Self = @This();

    /// MAC length in bytes (16 when unused capacity is included).
    pub const mac_length = SM4_BLOCK_SIZE;
    /// Input block length in bytes.
    pub const block_length = SM4_BLOCK_SIZE;

    sm4: SM4,
    k1: [SM4_BLOCK_SIZE]u8,
    k2: [SM4_BLOCK_SIZE]u8,
    state: [SM4_BLOCK_SIZE]u8,
    buf: [SM4_BLOCK_SIZE]u8,
    buf_len: u8,

    /// Create a CMAC state for `key` and derive the subkeys.
    ///
    /// Errors: none.
    pub fn init(key: *const [SM4_KEY_SIZE]u8) SM4_CMAC {
        const sm4_ctx = SM4.init(key);
        var l: [SM4_BLOCK_SIZE]u8 = @splat(0);
        sm4_ctx.encryptBlock(&l, &l);
        const k1 = dbl(l);
        return .{
            .sm4 = sm4_ctx,
            .k1 = k1,
            .k2 = dbl(k1),
            .state = @splat(0),
            .buf = undefined,
            .buf_len = 0,
        };
    }

    /// Absorb more input into the state.
    ///
    /// Errors: none.
    pub fn update(self: *Self, b: []const u8) void {
        var rest = b;
        while (rest.len > 0) {
            if (self.buf_len == block_length) {
                self.processBlock(&self.buf, null);
                self.buf_len = 0;
            }
            const n = @min(block_length - self.buf_len, rest.len);
            @memcpy(self.buf[self.buf_len..][0..n], rest[0..n]);
            self.buf_len += @intCast(n);
            rest = rest[n..];
        }
    }

    /// Finish and write the 16-byte MAC into `out`.
    ///
    /// Errors: none. The state is spent afterwards.
    pub fn final(self: *Self, out: *[mac_length]u8) void {
        const complete = self.buf_len == block_length;
        if (!complete) {
            self.buf[self.buf_len] = 0x80;
            @memset(self.buf[self.buf_len + 1 ..], 0);
        }
        self.processBlock(&self.buf, if (complete) &self.k1 else &self.k2);
        out.* = self.state;
    }

    /// Finish and return the 16-byte MAC.
    ///
    /// Errors: none.
    pub fn finalResult(self: *Self) [mac_length]u8 {
        var out: [mac_length]u8 = undefined;
        self.final(&out);
        return out;
    }

    fn processBlock(self: *Self, block: *const [block_length]u8, subkey: ?*const [mac_length]u8) void {
        var m = block.*;
        for (0..mac_length) |i| {
            m[i] ^= self.state[i];
            if (subkey) |sk| m[i] ^= sk[i];
        }
        self.sm4.encryptBlock(&m, &self.state);
    }

    fn dbl(v: [mac_length]u8) [mac_length]u8 {
        var out: [mac_length]u8 = undefined;
        var carry: u8 = 0;
        var i: usize = mac_length;
        while (i > 0) {
            i -= 1;
            out[i] = (v[i] << 1) | carry;
            carry = v[i] >> 7;
        }
        if (v[0] & 0x80 != 0) out[mac_length - 1] ^= 0x87;
        return out;
    }
};

/// One-shot SM4-CMAC of `message` under `key`, 16 bytes.
///
/// Errors: none.
pub fn cmac(key: *const [SM4_KEY_SIZE]u8, message: []const u8) [SM4_CMAC.mac_length]u8 {
    var ctx = SM4_CMAC.init(key);
    ctx.update(message);
    return ctx.finalResult();
}

// Test vector from GM/T 0002-2012
test "SM4 Known Answer Test" {
    // Test key and plaintext
    const key = [16]u8{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    };
    const plaintext = [16]u8{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    };
    const expected_ciphertext = [16]u8{
        0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e,
        0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e, 0x42, 0x46,
    };

    // Initialize context
    const ctx = SM4.init(&key);

    // Test encryption
    var ciphertext: [16]u8 = undefined;
    ctx.encryptBlock(&plaintext, &ciphertext);
    try std.testing.expectEqualSlices(u8, &expected_ciphertext, &ciphertext);

    // Test decryption
    var decrypted: [16]u8 = undefined;
    ctx.decryptBlock(&ciphertext, &decrypted);
    try std.testing.expectEqualSlices(u8, &plaintext, &decrypted);
}

// 性能测试函数

/// Library version of this module (shared with the rest of `gmlib`).
pub const version = @import("version.zig").current;

/// Library version rendered as `"major.minor.patch"`.
pub const version_string = @import("version.zig").string;

/// Return the library version as a newly allocated string.
///
/// Errors: `OutOfMemory`.
pub fn getVersion(allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
    return allocator.dupe(u8, version_string);
}
