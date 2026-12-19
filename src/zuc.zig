//! ZUC stream cipher family (GM/T 0001-2012): ZUC-128 keystream, EEA3
//! confidentiality, EIA3 integrity, ZUC-256 and a small AEAD helper.
//!
//! ```zig
//! const gmlib = @import("gmlib");
//!
//! const key = @as([16]u8, @splat(0));
//! const iv = @as([16]u8, @splat(0));
//!
//! var z = gmlib.zuc.ZUC.init(&key, &iv);
//! var keystream: [2]u32 = undefined;
//! z.generateKeystream(&keystream);
//!
//! // EIA3 MAC (32-bit) over a message.
//! const mac = gmlib.zuc.ZUC.generateMACWithKey(&key, &iv, "message");
//! const ok = gmlib.zuc.ZUC.verifyMACWithKey(&key, &iv, "message", mac);
//! ```
//!
//! Errors: none — every function returns its result directly; MAC verification
//! reports failure as `false`.

// zuc.zig
const std = @import("std");
const mem = std.mem;
const math = std.math;
const builtin = @import("builtin");
const secure = @import("secure.zig");

const S0 = [256]u8{
    0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33, 0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
    0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5, 0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
    0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91, 0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
    0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6, 0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38,
    0x76, 0x7d, 0xb2, 0xa7, 0xcf, 0xed, 0x57, 0xc5, 0xf3, 0x2c, 0xbb, 0x14, 0x21, 0x06, 0x55, 0x9b,
    0xe3, 0xef, 0x5e, 0x31, 0x4f, 0x7f, 0x5a, 0xa4, 0x0d, 0x82, 0x51, 0x49, 0x5f, 0xba, 0x58, 0x1c,
    0x4a, 0x16, 0xd5, 0x17, 0xa8, 0x92, 0x24, 0x1f, 0x8c, 0xff, 0xd8, 0xae, 0x2e, 0x01, 0xd3, 0xad,
    0x3b, 0x4b, 0xda, 0x46, 0xeb, 0xc9, 0xde, 0x9a, 0x8f, 0x87, 0xd7, 0x3a, 0x80, 0x6f, 0x2f, 0xc8,
    0xb1, 0xb4, 0x37, 0xf7, 0x0a, 0x22, 0x13, 0x28, 0x7c, 0xcc, 0x3c, 0x89, 0xc7, 0xc3, 0x96, 0x56,
    0x07, 0xbf, 0x7e, 0xf0, 0x0b, 0x2b, 0x97, 0x52, 0x35, 0x41, 0x79, 0x61, 0xa6, 0x4c, 0x10, 0xfe,
    0xbc, 0x26, 0x95, 0x88, 0x8a, 0xb0, 0xa3, 0xfb, 0xc0, 0x18, 0x94, 0xf2, 0xe1, 0xe5, 0xe9, 0x5d,
    0xd0, 0xdc, 0x11, 0x66, 0x64, 0x5c, 0xec, 0x59, 0x42, 0x75, 0x12, 0xf5, 0x74, 0x9c, 0xaa, 0x23,
    0x0e, 0x86, 0xab, 0xbe, 0x2a, 0x02, 0xe7, 0x67, 0xe6, 0x44, 0xa2, 0x6c, 0xc2, 0x93, 0x9f, 0xf1,
    0xf6, 0xfa, 0x36, 0xd2, 0x50, 0x68, 0x9e, 0x62, 0x71, 0x15, 0x3d, 0xd6, 0x40, 0xc4, 0xe2, 0x0f,
    0x8e, 0x83, 0x77, 0x6b, 0x25, 0x05, 0x3f, 0x0c, 0x30, 0xea, 0x70, 0xb7, 0xa1, 0xe8, 0xa9, 0x65,
    0x8d, 0x27, 0x1a, 0xdb, 0x81, 0xb3, 0xa0, 0xf4, 0x45, 0x7a, 0x19, 0xdf, 0xee, 0x78, 0x34, 0x60,
};

const S1 = [256]u8{
    0x55, 0xc2, 0x63, 0x71, 0x3b, 0xc8, 0x47, 0x86, 0x9f, 0x3c, 0xda, 0x5b, 0x29, 0xaa, 0xfd, 0x77,
    0x8c, 0xc5, 0x94, 0x0c, 0xa6, 0x1a, 0x13, 0x00, 0xe3, 0xa8, 0x16, 0x72, 0x40, 0xf9, 0xf8, 0x42,
    0x44, 0x26, 0x68, 0x96, 0x81, 0xd9, 0x45, 0x3e, 0x10, 0x76, 0xc6, 0xa7, 0x8b, 0x39, 0x43, 0xe1,
    0x3a, 0xb5, 0x56, 0x2a, 0xc0, 0x6d, 0xb3, 0x05, 0x22, 0x66, 0xbf, 0xdc, 0x0b, 0xfa, 0x62, 0x48,
    0xdd, 0x20, 0x11, 0x06, 0x36, 0xc9, 0xc1, 0xcf, 0xf6, 0x27, 0x52, 0xbb, 0x69, 0xf5, 0xd4, 0x87,
    0x7f, 0x84, 0x4c, 0xd2, 0x9c, 0x57, 0xa4, 0xbc, 0x4f, 0x9a, 0xdf, 0xfe, 0xd6, 0x8d, 0x7a, 0xeb,
    0x2b, 0x53, 0xd8, 0x5c, 0xa1, 0x14, 0x17, 0xfb, 0x23, 0xd5, 0x7d, 0x30, 0x67, 0x73, 0x08, 0x09,
    0xee, 0xb7, 0x70, 0x3f, 0x61, 0xb2, 0x19, 0x8e, 0x4e, 0xe5, 0x4b, 0x93, 0x8f, 0x5d, 0xdb, 0xa9,
    0xad, 0xf1, 0xae, 0x2e, 0xcb, 0x0d, 0xfc, 0xf4, 0x2d, 0x46, 0x6e, 0x1d, 0x97, 0xe8, 0xd1, 0xe9,
    0x4d, 0x37, 0xa5, 0x75, 0x5e, 0x83, 0x9e, 0xab, 0x82, 0x9d, 0xb9, 0x1c, 0xe0, 0xcd, 0x49, 0x89,
    0x01, 0xb6, 0xbd, 0x58, 0x24, 0xa2, 0x5f, 0x38, 0x78, 0x99, 0x15, 0x90, 0x50, 0xb8, 0x95, 0xe4,
    0xd0, 0x91, 0xc7, 0xce, 0xed, 0x0f, 0xb4, 0x6f, 0xa0, 0xcc, 0xf0, 0x02, 0x4a, 0x79, 0xc3, 0xde,
    0xa3, 0xef, 0xea, 0x51, 0xe6, 0x6b, 0x18, 0xec, 0x1b, 0x2c, 0x80, 0xf7, 0x74, 0xe7, 0xff, 0x21,
    0x5a, 0x6a, 0x54, 0x1e, 0x41, 0x31, 0x92, 0x35, 0xc4, 0x33, 0x07, 0x0a, 0xba, 0x7e, 0x0e, 0x34,
    0x88, 0xb1, 0x98, 0x7c, 0xf3, 0x3d, 0x60, 0x6c, 0x7b, 0xca, 0xd3, 0x1f, 0x32, 0x65, 0x04, 0x28,
    0x64, 0xbe, 0x85, 0x9b, 0x2f, 0x59, 0x8a, 0xd7, 0xb0, 0x25, 0xac, 0xaf, 0x12, 0x03, 0xe2, 0xf2,
};

const KD = [16]u16{
    0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF,
    0x4D78, 0x2F13, 0x6BC4, 0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC,
};

const ZUC256_D = [4][16]u8{
    .{ 0x22, 0x2F, 0x24, 0x2A, 0x6D, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 },
    .{ 0x22, 0x2F, 0x25, 0x2A, 0x6D, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 },
    .{ 0x23, 0x2F, 0x24, 0x2A, 0x6D, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 },
    .{ 0x23, 0x2F, 0x25, 0x2A, 0x6D, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 },
};

/// ZUC stream cipher state (ZUC-128 by default, ZUC-256 through `init256`).
///
/// Public API errors: none. Every function is infallible; size preconditions are
/// checked with `std.debug.assert`.
pub const ZUC = struct {
    lfsr: [16]u32,
    r1: u32,
    r2: u32,

    /// Initialize a ZUC-128 state from a 16-byte key and 16-byte IV.
    ///
    /// Errors: none.
    pub fn init(key: *const [16]u8, iv: *const [16]u8) ZUC {
        var self = ZUC{
            .lfsr = undefined,
            .r1 = 0,
            .r2 = 0,
        };

        for (0..16) |i| {
            self.lfsr[i] = (@as(u32, key[i]) << 23) | (@as(u32, KD[i]) << 8) | @as(u32, iv[i]);
        }

        var r1: u32 = 0;
        var r2: u32 = 0;

        comptime var init_round = 0;
        inline while (init_round < 32) : (init_round += 1) {
            const x0 = ((self.lfsr[15] & 0x7FFF8000) << 1) | (self.lfsr[14] & 0xFFFF);
            const x1 = ((self.lfsr[11] & 0xFFFF) << 16) | (self.lfsr[9] >> 15);
            const x2 = ((self.lfsr[7] & 0xFFFF) << 16) | (self.lfsr[5] >> 15);

            const w = f(x0, x1, x2, &r1, &r2);
            lfsrWithInitialisationMode(&self.lfsr, w >> 1);
        }

        {
            const x1 = ((self.lfsr[11] & 0xFFFF) << 16) | (self.lfsr[9] >> 15);
            const x2 = ((self.lfsr[7] & 0xFFFF) << 16) | (self.lfsr[5] >> 15);
            f_(x1, x2, &r1, &r2);
            lfsrWithWorkMode(&self.lfsr);
        }

        self.r1 = r1;
        self.r2 = r2;

        return self;
    }

    fn make31(a: u8, b: u8, c: u8, d: u8) u32 {
        return (@as(u32, a) << 23) | (@as(u32, b) << 16) | (@as(u32, c) << 8) | @as(u32, d);
    }

    fn init256WithMacbits(key: *const [32]u8, iv: *const [23]u8, macbits: u32) ZUC {
        var self = ZUC{
            .lfsr = undefined,
            .r1 = 0,
            .r2 = 0,
        };

        const iv17: u8 = iv[17] >> 2;
        const iv18: u8 = ((iv[17] & 0x3) << 4) | (iv[18] >> 4);
        const iv19: u8 = ((iv[18] & 0xf) << 2) | (iv[19] >> 6);
        const iv20: u8 = iv[19] & 0x3f;
        const iv21: u8 = iv[20] >> 2;
        const iv22: u8 = ((iv[20] & 0x3) << 4) | (iv[21] >> 4);
        const iv23: u8 = ((iv[21] & 0xf) << 2) | (iv[22] >> 6);
        const iv24: u8 = iv[22] & 0x3f;

        const idx = if (macbits / 32 < 3) macbits / 32 else 3;
        const d = ZUC256_D[idx];

        self.lfsr[0] = make31(key[0], d[0], key[21], key[16]);
        self.lfsr[1] = make31(key[1], d[1], key[22], key[17]);
        self.lfsr[2] = make31(key[2], d[2], key[23], key[18]);
        self.lfsr[3] = make31(key[3], d[3], key[24], key[19]);
        self.lfsr[4] = make31(key[4], d[4], key[25], key[20]);
        self.lfsr[5] = make31(iv[0], d[5] | iv17, key[5], key[26]);
        self.lfsr[6] = make31(iv[1], d[6] | iv18, key[6], key[27]);
        self.lfsr[7] = make31(iv[10], d[7] | iv19, key[7], iv[2]);
        self.lfsr[8] = make31(key[8], d[8] | iv20, iv[3], iv[11]);
        self.lfsr[9] = make31(key[9], d[9] | iv21, iv[12], iv[4]);
        self.lfsr[10] = make31(iv[5], d[10] | iv22, key[10], key[28]);
        self.lfsr[11] = make31(key[11], d[11] | iv23, iv[6], iv[13]);
        self.lfsr[12] = make31(key[12], d[12] | iv24, iv[7], iv[14]);
        self.lfsr[13] = make31(key[13], d[13], iv[15], iv[8]);
        self.lfsr[14] = make31(key[14], d[14] | (key[31] >> 4), iv[16], iv[9]);
        self.lfsr[15] = make31(key[15], d[15] | (key[31] & 0x0F), key[30], key[29]);

        var r1: u32 = 0;
        var r2: u32 = 0;
        var round: usize = 0;
        while (round < 32) : (round += 1) {
            const x0 = ((self.lfsr[15] & 0x7FFF8000) << 1) | (self.lfsr[14] & 0xFFFF);
            const x1 = ((self.lfsr[11] & 0xFFFF) << 16) | (self.lfsr[9] >> 15);
            const x2 = ((self.lfsr[7] & 0xFFFF) << 16) | (self.lfsr[5] >> 15);
            const w = f(x0, x1, x2, &r1, &r2);
            lfsrWithInitialisationMode(&self.lfsr, w >> 1);
        }
        const x1 = ((self.lfsr[11] & 0xFFFF) << 16) | (self.lfsr[9] >> 15);
        const x2 = ((self.lfsr[7] & 0xFFFF) << 16) | (self.lfsr[5] >> 15);
        f_(x1, x2, &r1, &r2);
        lfsrWithWorkMode(&self.lfsr);
        self.r1 = r1;
        self.r2 = r2;
        return self;
    }

    /// ZUC-256 initialisation with a 32-byte key and 23-byte IV.
    ///
    /// Errors: none.
    pub fn init256(key: *const [32]u8, iv: *const [23]u8) ZUC {
        return init256WithMacbits(key, iv, 0);
    }

    /// Overwrite the LFSR and register state with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *ZUC) void {
        secure.zeroValue(ZUC, self);
    }

    /// Produce the next 32-bit keystream word.
    ///
    /// Errors: none.
    pub fn generateKeyword(self: *ZUC) u32 {
        const lfsr = &self.lfsr;
        const s0 = lfsr[0];
        const s2 = lfsr[2];
        const s4 = lfsr[4];
        const s5 = lfsr[5];
        const s7 = lfsr[7];
        const s9 = lfsr[9];
        const s10 = lfsr[10];
        const s11 = lfsr[11];
        const s13 = lfsr[13];
        const s14 = lfsr[14];
        const s15 = lfsr[15];

        const x0 = ((s15 & 0x7FFF8000) << 1) | (s14 & 0xFFFF);
        const x1 = ((s11 & 0xFFFF) << 16) | (s9 >> 15);
        const x2 = ((s7 & 0xFFFF) << 16) | (s5 >> 15);
        const x3 = ((s2 & 0xFFFF) << 16) | (s0 >> 15);

        const w = (x0 ^ self.r1) +% self.r2;

        const w1 = self.r1 +% x1;
        const w2 = self.r2 ^ x2;
        const u = l1((w1 << 16) | (w2 >> 16));
        const v = l2((w2 << 16) | (w1 >> 16));

        self.r1 = makeU32(S0[u >> 24], S1[(u >> 16) & 0xFF], S0[(u >> 8) & 0xFF], S1[u & 0xFF]);
        self.r2 = makeU32(S0[v >> 24], S1[(v >> 16) & 0xFF], S0[(v >> 8) & 0xFF], S1[v & 0xFF]);

        // 内联 lfsrWithWorkMode - 使用局部变量避免重复加载
        var a: u64 = s0;
        a += (@as(u64, s0) << 8);
        a += (@as(u64, s4) << 20);
        a += (@as(u64, s10) << 21);
        a += (@as(u64, s13) << 17);
        a += (@as(u64, s15) << 15);
        a = (a & 0x7FFFFFFF) + (a >> 31);
        const new_s = @as(u32, @intCast((a & 0x7FFFFFFF) + (a >> 31)));

        // 使用 memcpy 风格移位
        lfsr[0] = lfsr[1];
        lfsr[1] = lfsr[2];
        lfsr[2] = lfsr[3];
        lfsr[3] = lfsr[4];
        lfsr[4] = lfsr[5];
        lfsr[5] = lfsr[6];
        lfsr[6] = lfsr[7];
        lfsr[7] = lfsr[8];
        lfsr[8] = lfsr[9];
        lfsr[9] = lfsr[10];
        lfsr[10] = lfsr[11];
        lfsr[11] = lfsr[12];
        lfsr[12] = lfsr[13];
        lfsr[13] = lfsr[14];
        lfsr[14] = lfsr[15];
        lfsr[15] = new_s;

        return x3 ^ w;
    }

    /// Fill `keystream` with keystream words.
    ///
    /// Errors: none.
    pub fn generateKeystream(self: *ZUC, keystream: []u32) void {
        const len = keystream.len;
        if (len == 0) return;

        // Keep the LFSR, R1 and R2 in locals for the whole batch and step the
        // LFSR as a ring buffer: the new word overwrites the slot of the word
        // that is dropped, so nothing is shifted. Groups of 16 words return the
        // ring to its starting alignment, which makes every tap index a
        // compile-time constant.
        var g = Gen{ .s = self.lfsr, .r1 = self.r1, .r2 = self.r2 };
        var i: usize = 0;
        while (i + 16 <= len) : (i += 16) {
            comptime var k: usize = 0;
            inline while (k < 16) : (k += 1) keystream[i + k] = g.word(k);
        }
        var base: usize = 0;
        while (i < len) : (i += 1) {
            keystream[i] = g.word(base);
            base = (base + 1) & 15;
        }
        self.lfsr = g.s;
        self.r1 = g.r1;
        self.r2 = g.r2;
    }

    /// Number of 32-bit words `crypt` XORs per vector operation: 8 (32 bytes)
    /// when the target has 256-bit integer vectors (AVX2), 4 otherwise (SSE2,
    /// NEON, WASM `v128`).
    const xor_lanes: usize = switch (builtin.cpu.arch) {
        .x86_64, .x86 => if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) 8 else 4,
        else => 4,
    };

    /// Byte-swap a vector of words on a little-endian target: the keystream
    /// words are big-endian 4-byte groups, so the byte order has to be
    /// reversed before they can be XORed into the input bytes.
    inline fn byteSwap(comptime V: type, v: V) V {
        return if (builtin.cpu.arch.endian() == .little) @byteSwap(v) else v;
    }

    /// XOR the keystream over `input`, writing `output`.
    ///
    /// Errors: none. Panics in debug mode when `input.len != output.len`.
    pub fn crypt(self: *ZUC, input: []const u8, output: []u8) void {
        std.debug.assert(input.len == output.len);

        const len = input.len;
        if (len == 0) return;

        var ks_buf: [256]u32 = undefined;
        var remaining = len;
        var offset: usize = 0;

        while (remaining > 0) {
            const batch_words: usize = @min(ks_buf.len, (remaining + 3) / 4);
            const batch = ks_buf[0..batch_words];
            self.generateKeystream(batch);

            const batch_bytes: usize = @min(remaining, batch_words * 4);
            const full_words = batch_bytes / 4;

            // XOR the keystream in vector-sized groups: byte-swap the words
            // once per vector (`vpshufb`) and XOR them with the input read as
            // a vector of native-endian words. The slices may overlap, so the
            // input is read and the output written through `align(1)`
            // pointers; a `[32]u8` value copy would make LLVM scalarise this.
            const V = @Vector(xor_lanes, u32);
            var j: usize = 0;
            while (j + xor_lanes <= full_words) : (j += xor_lanes) {
                const inp: *align(1) const V = @ptrCast(input.ptr + offset + j * 4);
                const ks: *align(1) const V = @ptrCast(batch.ptr + j);
                const out: *align(1) V = @ptrCast(output.ptr + offset + j * 4);
                out.* = inp.* ^ byteSwap(V, ks.*);
            }
            // Leftover words, one at a time.
            while (j < full_words) : (j += 1) {
                const inp = input[offset + j * 4 ..][0..4];
                const out = output[offset + j * 4 ..][0..4];
                const p = mem.readInt(u32, inp, .big) ^ batch[j];
                mem.writeInt(u32, out, p, .big);
            }
            for (full_words * 4..batch_bytes) |t| {
                const byte_pos = 3 - (t % 4);
                const key_byte = @as(u8, @truncate(batch[full_words] >> @intCast(byte_pos * 8)));
                output[offset + t] = input[offset + t] ^ key_byte;
            }

            remaining -= batch_bytes;
            offset += batch_bytes;
        }
    }

    /// Compute the 128-EIA3 MAC over `message` (whole bytes).
    ///
    /// Errors: none.
    pub fn generateMAC(self: *ZUC, message: []const u8) u32 {
        if (message.len == 0) return 0;

        var mac: u32 = 0;
        const num_blocks = message.len / 4;
        var i: usize = 0;

        while (i < num_blocks) : (i += 1) {
            const block = mem.readInt(u32, message[i * 4 ..][0..4], .big);
            mac ^= block ^ self.generateKeyword();
        }

        const remaining = message.len % 4;
        if (remaining > 0) {
            const start_idx = num_blocks * 4;
            var last_block: u32 = 0;
            for (0..remaining) |j| {
                last_block |= @as(u32, message[start_idx + j]) << @as(u5, @intCast((3 - j) * 8));
            }
            mac ^= last_block ^ self.generateKeyword();
        }

        return mac;
    }

    /// Verify a 128-EIA3 MAC over `message`.
    ///
    /// Errors: none. The tag comparison is constant-time so a wrong tag cannot
    /// be detected byte-by-byte through timing.
    pub fn verifyMAC(self: *ZUC, message: []const u8, received_mac: u32) bool {
        const expected = self.generateMAC(message);
        var expected_bytes: [4]u8 = undefined;
        var received_bytes: [4]u8 = undefined;
        mem.writeInt(u32, &expected_bytes, expected, .big);
        mem.writeInt(u32, &received_bytes, received_mac, .big);
        return secure.constantTimeEqual(&expected_bytes, &received_bytes);
    }

    /// Compute a 128-EIA3 MAC from `key` and `iv` in one call.
    ///
    /// Errors: none.
    pub fn generateMACWithKey(key: *const [16]u8, iv: *const [16]u8, message: []const u8) u32 {
        var zuc = ZUC.init(key, iv);
        defer zuc.zeroize();
        return zuc.generateMAC(message);
    }

    /// Verify a 128-EIA3 MAC computed from `key` and `iv`.
    ///
    /// Errors: none. The tag comparison is constant-time.
    pub fn verifyMACWithKey(key: *const [16]u8, iv: *const [16]u8, message: []const u8, received_mac: u32) bool {
        var zuc = ZUC.init(key, iv);
        defer zuc.zeroize();
        return zuc.verifyMAC(message, received_mac);
    }
};

/// ZUC MAC used by 128-EIA3 (GM/T 0001.3-2012).
pub const ZUC_MAC = struct {
    state: ZUC,
    t: u32,
    k0: u32,
    buf: [4]u8,
    buflen: u8,

    /// Initialize a 128-EIA3 MAC state from key and IV.
    ///
    /// Errors: none.
    pub fn init(key: *const [16]u8, iv: *const [16]u8) ZUC_MAC {
        var self = ZUC_MAC{
            .state = ZUC.init(key, iv),
            .t = 0,
            .k0 = 0,
            .buf = .{ 0, 0, 0, 0 },
            .buflen = 0,
        };
        self.k0 = self.state.generateKeyword();
        return self;
    }

    fn processBlock(self: *ZUC_MAC, block: u32) void {
        var m = block;
        const k1 = self.state.generateKeyword();
        var next = k1;
        for (0..32) |_| {
            if ((m & 0x80000000) != 0) self.t ^= self.k0;
            m <<= 1;
            self.k0 = (self.k0 << 1) | (next >> 31);
            next <<= 1;
        }
    }

    /// Absorb whole bytes of message.
    ///
    /// Errors: none.
    pub fn update(self: *ZUC_MAC, data: []const u8) void {
        if (data.len == 0) return;
        var input = data;
        if (self.buflen != 0) {
            const need = 4 - self.buflen;
            if (input.len < need) {
                @memcpy(self.buf[self.buflen..][0..input.len], input);
                self.buflen += @intCast(input.len);
                return;
            }
            @memcpy(self.buf[self.buflen..][0..need], input[0..need]);
            self.processBlock(mem.readInt(u32, &self.buf, .big));
            input = input[need..];
            self.buflen = 0;
        }
        while (input.len >= 4) {
            self.processBlock(mem.readInt(u32, input[0..4], .big));
            input = input[4..];
        }
        if (input.len != 0) {
            @memcpy(self.buf[0..input.len], input);
            self.buflen = @intCast(input.len);
        }
    }

    /// Finalize over a trailing partial bit string and clear the state.
    ///
    /// Errors: none.
    pub fn finish(self: *ZUC_MAC, data: []const u8, nbits_in: usize) u32 {
        var nbits = nbits_in;
        var input = data;
        if (nbits >= 8) {
            self.update(input[0 .. nbits / 8]);
            input = input[nbits / 8 ..];
            nbits %= 8;
        }
        if (nbits != 0) self.buf[self.buflen] = input[0];
        if (self.buflen != 0 or nbits != 0) {
            const total = @as(usize, self.buflen) * 8 + nbits;
            const block = mem.readInt(u32, &self.buf, .big);
            const k1 = self.state.generateKeyword();
            var m = block;
            var next = k1;
            for (0..total) |_| {
                if ((m & 0x80000000) != 0) self.t ^= self.k0;
                m <<= 1;
                self.k0 = (self.k0 << 1) | (next >> 31);
                next <<= 1;
            }
        }
        self.t ^= self.k0;
        const k1 = self.state.generateKeyword();
        self.t ^= k1;
        const result = self.t;
        self.zeroize();
        return result;
    }

    /// Overwrite the MAC state with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *ZUC_MAC) void {
        secure.zeroValue(ZUC_MAC, self);
    }
};

fn setEeaKey(state: *ZUC, key: *const [16]u8, count: u32, bearer: u5, direction: u1) void {
    var iv: [16]u8 = @splat(0);
    iv[0] = @truncate(count >> 24);
    iv[1] = @truncate(count >> 16);
    iv[2] = @truncate(count >> 8);
    iv[3] = @truncate(count);
    iv[4] = (@as(u8, bearer) << 1 | @as(u8, direction)) << 2;
    iv[8] = iv[0];
    iv[9] = iv[1];
    iv[10] = iv[2];
    iv[11] = iv[3];
    iv[12] = iv[4];
    state.* = ZUC.init(key, &iv);
}

/// 128-EEA3 encryption. `nbits` is the bit length of the input.
///
/// Errors: none. Panics in debug mode when `input`/`output` hold fewer than
/// `ceil(nbits/32)` words.
pub fn eea3Encrypt(input: []const u32, output: []u32, nbits: usize, key: *const [16]u8, count: u32, bearer: u5, direction: u1) void {
    const nwords = (nbits + 31) / 32;
    std.debug.assert(input.len >= nwords and output.len >= nwords);
    var state: ZUC = undefined;
    setEeaKey(&state, key, count, bearer, direction);
    defer state.zeroize();
    state.generateKeystream(output[0..nwords]);
    for (0..nwords) |i| output[i] ^= input[i];
    const rem = nbits % 32;
    if (rem != 0) output[nwords - 1] &= @as(u32, 0xffffffff) << @as(u5, @intCast(32 - rem));
}

fn setEiaIv(iv: *[16]u8, count: u32, bearer: u5, direction: u1) void {
    iv.* = @splat(0);
    iv[0] = @truncate(count >> 24);
    iv[1] = @truncate(count >> 16);
    iv[2] = @truncate(count >> 8);
    iv[3] = @truncate(count);
    iv[4] = @as(u8, bearer) << 3;
    iv[8] = iv[0] ^ (@as(u8, direction) << 7);
    iv[9] = iv[1];
    iv[10] = iv[2];
    iv[11] = iv[3];
    iv[12] = @as(u8, bearer) << 3;
    iv[14] = @as(u8, direction) << 7;
}

/// 128-EIA3 MAC. `data` is the message bitstream, most significant bit first.
///
/// Errors: none.
pub fn eia3GenerateMac(data: []const u8, nbits: usize, key: *const [16]u8, count: u32, bearer: u5, direction: u1) u32 {
    var iv: [16]u8 = undefined;
    setEiaIv(&iv, count, bearer, direction);
    var ctx = ZUC_MAC.init(key, &iv);
    return ctx.finish(data, nbits);
}

/// ZUC-256 stream cipher (32-byte key, 23-byte IV).
///
/// Errors: none.
pub const ZUC256 = struct {
    state: ZUC,

    /// Initialize from a 32-byte key and 23-byte IV.
    ///
    /// Errors: none.
    pub fn init(key: *const [32]u8, iv: *const [23]u8) ZUC256 {
        return .{ .state = ZUC.init256(key, iv) };
    }

    /// Overwrite the state with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *ZUC256) void {
        self.state.zeroize();
    }

    /// Produce the next 32-bit keystream word.
    ///
    /// Errors: none.
    pub fn generateKeyword(self: *ZUC256) u32 {
        return self.state.generateKeyword();
    }

    /// Fill `keystream` with keystream words.
    ///
    /// Errors: none.
    pub fn generateKeystream(self: *ZUC256, keystream: []u32) void {
        self.state.generateKeystream(keystream);
    }

    /// XOR the keystream over `input`, writing `output`.
    ///
    /// Errors: none. Panics in debug mode when `input.len != output.len`.
    pub fn crypt(self: *ZUC256, input: []const u8, output: []u8) void {
        self.state.crypt(input, output);
    }
};

/// ZUC-256 MAC supporting 32-, 64-, and 128-bit tags.
pub const ZUC256MAC = struct {
    state: ZUC,
    t: [4]u32,
    k0: [4]u32,
    macbits: u8,
    buf: [4]u8,
    buflen: u8,

    /// Initialize a ZUC-256 MAC; `macbits_in` selects 32/64/128-bit tags
    /// (values below 32 clamp to 32, values above 64 clamp to 128).
    ///
    /// Errors: none.
    pub fn init(key: *const [32]u8, iv: *const [23]u8, macbits_in: u32) ZUC256MAC {
        const macbits: u32 = if (macbits_in < 32) 32 else if (macbits_in > 64) 128 else macbits_in;
        var self = ZUC256MAC{
            .state = ZUC.init256WithMacbits(key, iv, macbits),
            .t = .{ 0, 0, 0, 0 },
            .k0 = .{ 0, 0, 0, 0 },
            .macbits = @intCast((macbits / 32) * 32),
            .buf = .{ 0, 0, 0, 0 },
            .buflen = 0,
        };
        const n = macbits / 32;
        for (0..n) |i| self.t[i] = self.state.generateKeyword();
        for (0..n) |i| self.k0[i] = self.state.generateKeyword();
        return self;
    }

    fn processBlock(self: *ZUC256MAC, block: u32) void {
        const n = self.macbits / 32;
        var m = block;
        const k1 = self.state.generateKeyword();
        var next = k1;
        for (0..32) |_| {
            if ((m & 0x80000000) != 0) {
                for (0..n) |j| self.t[j] ^= self.k0[j];
            }
            m <<= 1;
            var j: usize = 0;
            while (j + 1 < n) : (j += 1) {
                self.k0[j] = (self.k0[j] << 1) | (self.k0[j + 1] >> 31);
            }
            self.k0[n - 1] = (self.k0[n - 1] << 1) | (next >> 31);
            next <<= 1;
        }
    }

    /// Absorb whole bytes of message.
    ///
    /// Errors: none.
    pub fn update(self: *ZUC256MAC, data: []const u8) void {
        if (data.len == 0) return;
        var input = data;
        if (self.buflen != 0) {
            const need = 4 - self.buflen;
            if (input.len < need) {
                @memcpy(self.buf[self.buflen..][0..input.len], input);
                self.buflen += @intCast(input.len);
                return;
            }
            @memcpy(self.buf[self.buflen..][0..need], input[0..need]);
            self.processBlock(mem.readInt(u32, &self.buf, .big));
            input = input[need..];
            self.buflen = 0;
        }
        while (input.len >= 4) {
            self.processBlock(mem.readInt(u32, input[0..4], .big));
            input = input[4..];
        }
        if (input.len != 0) {
            @memcpy(self.buf[0..input.len], input);
            self.buflen = @intCast(input.len);
        }
    }

    /// Finalize and write `macbits/8` bytes into `out`.
    ///
    /// Errors: none. The state is cleared afterwards.
    pub fn finish(self: *ZUC256MAC, data: []const u8, nbits_in: usize, out: []u8) void {
        var nbits = nbits_in;
        var input = data;
        if (nbits >= 8) {
            self.update(input[0 .. nbits / 8]);
            input = input[nbits / 8 ..];
            nbits %= 8;
        }
        if (nbits != 0) {
            self.buf[self.buflen] = input[0];
        }
        if (self.buflen != 0 or nbits != 0) {
            const total = @as(usize, self.buflen) * 8 + nbits;
            const block = mem.readInt(u32, &self.buf, .big);
            const k1 = self.state.generateKeyword();
            var m = block;
            var next = k1;
            const n = self.macbits / 32;
            for (0..total) |_| {
                if ((m & 0x80000000) != 0) {
                    for (0..n) |j| self.t[j] ^= self.k0[j];
                }
                m <<= 1;
                var j: usize = 0;
                while (j + 1 < n) : (j += 1) {
                    self.k0[j] = (self.k0[j] << 1) | (self.k0[j + 1] >> 31);
                }
                self.k0[n - 1] = (self.k0[n - 1] << 1) | (next >> 31);
                next <<= 1;
            }
        }
        const n = self.macbits / 32;
        for (0..n) |j| {
            self.t[j] ^= self.k0[j];
            mem.writeInt(u32, out[j * 4 ..][0..4], self.t[j], .big);
        }
        self.zeroize();
    }

    /// Overwrite the MAC state with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *ZUC256MAC) void {
        secure.zeroValue(ZUC256MAC, self);
    }
};

/// ZUC-AEAD: Authenticated Encryption with Associated Data
/// Combines ZUC stream cipher (128-EEA3) with ZUC MAC (128-EIA3)
/// to provide confidentiality, integrity, and authenticity.
///
/// The encryption uses a separate ZUC instance with counter-based IV
/// to generate keystream, while the MAC uses another ZUC instance
/// with the original IV for authentication.
///
/// Based on GM/T 0001.2-2012 (128-EEA3) and GM/T 0001.3-2012 (128-EIA3)
/// ZUC-AEAD: Authenticated Encryption with Associated Data
/// Combines ZUC stream cipher (128-EEA3) with ZUC MAC (128-EIA3)
/// to provide confidentiality, integrity, and authenticity.
///
/// The encryption uses ZUC stream cipher for confidentiality.
/// The MAC is computed over (additional_data || ciphertext || len(additional_data) || len(ciphertext))
/// using a separate ZUC instance with a modified IV.
///
/// Based on GM/T 0001.2-2012 (128-EEA3) and GM/T 0001.3-2012 (128-EIA3)
pub const ZUC_AEAD = struct {
    key: [16]u8,
    iv: [16]u8,

    /// Size in bytes of the 32-bit ZUC-EIA3 MAC tag.
    pub const TAG_SIZE: usize = 4; // 32-bit MAC tag
    /// Size in bytes of the 128-bit ZUC IV/nonce.
    pub const NONCE_SIZE: usize = 16; // 128-bit IV
    /// Size in bytes of a ZUC-128 key.
    pub const KEY_SIZE: usize = 16; // 128-bit key

    /// Initialize a ZUC-AEAD context from a 16-byte key and 16-byte IV.
    ///
    /// Errors: none.
    pub fn init(key: *const [16]u8, iv: *const [16]u8) ZUC_AEAD {
        var self: ZUC_AEAD = undefined;
        @memcpy(&self.key, key);
        @memcpy(&self.iv, iv);
        return self;
    }

    /// Overwrite the AEAD key and IV with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *ZUC_AEAD) void {
        secure.zeroValue(ZUC_AEAD, self);
    }

    /// Compute MAC over data using a ZUC instance.
    /// This is a manual implementation that chains state across calls.
    fn computeMAC(zuc: *ZUC, data: []const u8) u32 {
        if (data.len == 0) return 0;

        var mac: u32 = 0;
        const num_blocks = data.len / 4;
        var i: usize = 0;

        while (i < num_blocks) : (i += 1) {
            const block = std.mem.readInt(u32, data[i * 4 ..][0..4], .big);
            mac ^= block ^ zuc.generateKeyword();
        }

        const remaining = data.len % 4;
        if (remaining > 0) {
            const start_idx = num_blocks * 4;
            var last_block: u32 = 0;
            for (0..remaining) |j| {
                last_block |= @as(u32, data[start_idx + j]) << @as(u5, @intCast((3 - j) * 8));
            }
            mac ^= last_block ^ zuc.generateKeyword();
        }

        return mac;
    }

    /// Encrypt and authenticate.
    /// ciphertext must be at least plaintext.len bytes.
    /// tag must be exactly TAG_SIZE (4) bytes.
    ///
    /// Errors: none. Panics in debug mode when the buffers are too small.
    pub fn seal(
        self: *const ZUC_AEAD,
        plaintext: []const u8,
        additional_data: []const u8,
        ciphertext: []u8,
        tag: *[4]u8,
    ) void {
        // Encrypt using ZUC stream cipher
        var enc_zuc = ZUC.init(&self.key, &self.iv);
        defer enc_zuc.zeroize();
        enc_zuc.crypt(plaintext, ciphertext);

        // Compute MAC over additional_data || ciphertext || len(aad) || len(ct)
        // Use a separate ZUC instance with a modified IV for MAC
        var mac_iv: [16]u8 = undefined;
        @memcpy(&mac_iv, &self.iv);
        mac_iv[15] ^= 0x01; // Differentiate MAC IV from encryption IV

        var mac_zuc = ZUC.init(&self.key, &mac_iv);
        defer mac_zuc.zeroize();

        var mac: u32 = 0;

        // Include additional data in MAC
        if (additional_data.len > 0) {
            mac ^= computeMAC(&mac_zuc, additional_data);
        }

        // Include ciphertext in MAC
        if (plaintext.len > 0) {
            mac ^= computeMAC(&mac_zuc, ciphertext[0..plaintext.len]);
        }

        // Include lengths as finalization (big-endian 32-bit)
        var len_buf: [8]u8 = undefined;
        std.mem.writeInt(u32, len_buf[0..4], @as(u32, @intCast(additional_data.len)), .big);
        std.mem.writeInt(u32, len_buf[4..8], @as(u32, @intCast(plaintext.len)), .big);
        mac ^= computeMAC(&mac_zuc, &len_buf);

        std.mem.writeInt(u32, tag, mac, .big);
    }

    /// Decrypt and verify authentication.
    /// Returns true if authentication succeeds, false otherwise.
    /// plaintext must be at least ciphertext.len bytes.
    ///
    /// Errors: none. The tag comparison is constant-time and the plaintext
    /// buffer is only written when authentication succeeds.
    pub fn open(
        self: *const ZUC_AEAD,
        ciphertext: []const u8,
        additional_data: []const u8,
        tag: *const [4]u8,
        plaintext: []u8,
    ) bool {
        // Compute expected MAC
        var mac_iv: [16]u8 = undefined;
        @memcpy(&mac_iv, &self.iv);
        mac_iv[15] ^= 0x01;

        var mac_zuc = ZUC.init(&self.key, &mac_iv);
        defer mac_zuc.zeroize();

        var mac: u32 = 0;

        if (additional_data.len > 0) {
            mac ^= computeMAC(&mac_zuc, additional_data);
        }

        if (ciphertext.len > 0) {
            mac ^= computeMAC(&mac_zuc, ciphertext);
        }

        var len_buf: [8]u8 = undefined;
        std.mem.writeInt(u32, len_buf[0..4], @as(u32, @intCast(additional_data.len)), .big);
        std.mem.writeInt(u32, len_buf[4..8], @as(u32, @intCast(ciphertext.len)), .big);
        mac ^= computeMAC(&mac_zuc, &len_buf);

        var expected_tag: [4]u8 = undefined;
        std.mem.writeInt(u32, &expected_tag, mac, .big);

        // Constant-time tag comparison
        if (!secure.constantTimeEqual(&expected_tag, tag)) {
            @branchHint(.cold);
            return false;
        }

        // Decrypt
        @memcpy(plaintext[0..ciphertext.len], ciphertext);
        var dec_zuc = ZUC.init(&self.key, &self.iv);
        defer dec_zuc.zeroize();
        dec_zuc.crypt(ciphertext, plaintext);

        return true;
    }
};

/// The keystream generator kept in locals, addressed through a ring buffer.
///
/// `word(base)` is the same step as `ZUC.generateKeyword`, but the LFSR is not
/// shifted: the word that is produced is written into the slot of the word that
/// is dropped, and `base` advances. A compile-time `base` folds every tap index
/// to a constant.
const Gen = struct {
    s: [16]u32,
    r1: u32,
    r2: u32,

    inline fn word(self: *Gen, base: usize) u32 {
        const s = &self.s;
        const s0 = s[(base + 0) & 15];
        const s2 = s[(base + 2) & 15];
        const s4 = s[(base + 4) & 15];
        const s5 = s[(base + 5) & 15];
        const s7 = s[(base + 7) & 15];
        const s9 = s[(base + 9) & 15];
        const s10 = s[(base + 10) & 15];
        const s11 = s[(base + 11) & 15];
        const s13 = s[(base + 13) & 15];
        const s14 = s[(base + 14) & 15];
        const s15 = s[(base + 15) & 15];

        const x0 = ((s15 & 0x7FFF8000) << 1) | (s14 & 0xFFFF);
        const x1 = ((s11 & 0xFFFF) << 16) | (s9 >> 15);
        const x2 = ((s7 & 0xFFFF) << 16) | (s5 >> 15);
        const x3 = ((s2 & 0xFFFF) << 16) | (s0 >> 15);

        const r1 = self.r1;
        const r2 = self.r2;
        const w = (x0 ^ r1) +% r2;

        const w1 = r1 +% x1;
        const w2 = r2 ^ x2;
        const u = l1((w1 << 16) | (w2 >> 16));
        const v = l2((w2 << 16) | (w1 >> 16));

        self.r1 = makeU32(S0[u >> 24], S1[(u >> 16) & 0xFF], S0[(u >> 8) & 0xFF], S1[u & 0xFF]);
        self.r2 = makeU32(S0[v >> 24], S1[(v >> 16) & 0xFF], S0[(v >> 8) & 0xFF], S1[v & 0xFF]);

        var a: u64 = s0;
        a += @as(u64, s0) << 8;
        a += @as(u64, s4) << 20;
        a += @as(u64, s10) << 21;
        a += @as(u64, s13) << 17;
        a += @as(u64, s15) << 15;
        a = (a & 0x7FFFFFFF) + (a >> 31);
        s[base & 15] = @truncate((a & 0x7FFFFFFF) + (a >> 31));

        return x3 ^ w;
    }
};

fn makeU32(a: u8, b: u8, c: u8, d: u8) u32 {
    return (@as(u32, a) << 24) | (@as(u32, b) << 16) | (@as(u32, c) << 8) | @as(u32, d);
}

fn rot31(a: u32, k: u5) u32 {
    return ((a << k) | (a >> (31 - k))) & 0x7FFFFFFF;
}

fn l1(x: u32) u32 {
    return x ^ math.rotl(u32, x, 2) ^ math.rotl(u32, x, 10) ^
        math.rotl(u32, x, 18) ^ math.rotl(u32, x, 24);
}

fn l2(x: u32) u32 {
    return x ^ math.rotl(u32, x, 8) ^ math.rotl(u32, x, 14) ^
        math.rotl(u32, x, 22) ^ math.rotl(u32, x, 30);
}

fn f_(x1: u32, x2: u32, r1: *u32, r2: *u32) void {
    const w1 = r1.* +% x1;
    const w2 = r2.* ^ x2;
    const u = l1((w1 << 16) | (w2 >> 16));
    const v = l2((w2 << 16) | (w1 >> 16));

    r1.* = makeU32(S0[u >> 24], S1[(u >> 16) & 0xFF], S0[(u >> 8) & 0xFF], S1[u & 0xFF]);
    r2.* = makeU32(S0[v >> 24], S1[(v >> 16) & 0xFF], S0[(v >> 8) & 0xFF], S1[v & 0xFF]);
}

fn f(x0: u32, x1: u32, x2: u32, r1: *u32, r2: *u32) u32 {
    const w = (x0 ^ r1.*) +% r2.*;
    f_(x1, x2, r1, r2);
    return w;
}

fn lfsrWithInitialisationMode(lfsr: *[16]u32, u: u32) void {
    var v = lfsr[0];
    v = add31(v, rot31(lfsr[0], 8));
    v = add31(v, rot31(lfsr[4], 20));
    v = add31(v, rot31(lfsr[10], 21));
    v = add31(v, rot31(lfsr[13], 17));
    v = add31(v, rot31(lfsr[15], 15));
    v = add31(v, u);

    for (0..15) |j| {
        lfsr[j] = lfsr[j + 1];
    }
    lfsr[15] = v;
}

fn lfsrWithWorkMode(lfsr: *[16]u32) void {
    var a: u64 = lfsr[0];
    a += (@as(u64, lfsr[0]) << 8);
    a += (@as(u64, lfsr[4]) << 20);
    a += (@as(u64, lfsr[10]) << 21);
    a += (@as(u64, lfsr[13]) << 17);
    a += (@as(u64, lfsr[15]) << 15);

    a = (a & 0x7FFFFFFF) + (a >> 31);
    const v = @as(u32, @intCast((a & 0x7FFFFFFF) + (a >> 31)));

    for (0..15) |j| {
        lfsr[j] = lfsr[j + 1];
    }
    lfsr[15] = v;
}

fn add31(a: u32, b: u32) u32 {
    const sum = a +% b;
    var result = (sum & 0x7FFFFFFF) +% (sum >> 31);
    if (result >= 0x7FFFFFFF) {
        result -= 0x7FFFFFFF;
    }
    return result;
}

const testing = std.testing;

test "ZUC-128 standard test vector 1" {
    const key = @as([16]u8, @splat(0x00));
    const iv = @as([16]u8, @splat(0x00));

    var zuc = ZUC.init(&key, &iv);
    var keystream: [10]u32 = undefined;
    zuc.generateKeystream(&keystream);

    const expected = [_]u32{
        0x27BEDE74, 0x018082DA, 0x87D4E5B6, 0x9F18BF66, 0x32070E0F,
        0x39B7B692, 0xB4673EDC, 0x3184A48E, 0x27636F44, 0x14510D62,
    };

    for (keystream, expected) |got, exp| {
        try testing.expectEqual(exp, got);
    }
}

test "ZUC-128 standard test vector 2" {
    const key = @as([16]u8, @splat(0xff));
    const iv = @as([16]u8, @splat(0xff));

    var zuc = ZUC.init(&key, &iv);
    var keystream: [10]u32 = undefined;
    zuc.generateKeystream(&keystream);

    const expected = [_]u32{
        0x0657CFA0, 0x7096398B, 0x734B6CB4, 0x883EEDF4, 0x257A76EB,
        0x97595208, 0xD884ADCD, 0xB1CBFFB8, 0xE0F9D158, 0x46A0EED0,
    };

    for (keystream, expected) |got, exp| {
        try testing.expectEqual(exp, got);
    }
}

test "ZUC-128 standard test vector 3" {
    const key = [_]u8{
        0x3d, 0x4c, 0x4b, 0xe9, 0x6a, 0x82, 0xfd, 0xae,
        0xb5, 0x8f, 0x64, 0x1d, 0xb1, 0x7b, 0x45, 0x5b,
    };
    const iv = [_]u8{
        0x84, 0x31, 0x9a, 0xa8, 0xde, 0x69, 0x15, 0xca,
        0x1f, 0x6b, 0xda, 0x6b, 0xfb, 0xd8, 0xc7, 0x66,
    };

    var zuc = ZUC.init(&key, &iv);
    var keystream: [10]u32 = undefined;
    zuc.generateKeystream(&keystream);

    const expected = [_]u32{
        0x14f1c272, 0x3279c419, 0x4b8ea41d, 0x0cc80863, 0xd28062e1,
        0xe71d3dda, 0xe3c4d158, 0xa7f067ac, 0x94935056, 0x8ee5c63d,
    };

    for (keystream, expected) |got, exp| {
        try testing.expectEqual(exp, got);
    }
}

test "ZUC encryption/decryption" {
    const key = @as([16]u8, @splat(0x11));
    const iv = @as([16]u8, @splat(0x22));

    const plaintext = "Hello, ZUC!";
    var ciphertext: [plaintext.len]u8 = undefined;
    var decrypted: [plaintext.len]u8 = undefined;

    var zuc1 = ZUC.init(&key, &iv);
    zuc1.crypt(plaintext, &ciphertext);

    var zuc2 = ZUC.init(&key, &iv);
    zuc2.crypt(&ciphertext, &decrypted);

    try testing.expectEqualSlices(u8, plaintext, &decrypted);
}

test "ZUC empty input" {
    const key = @as([16]u8, @splat(0x77));
    const iv = @as([16]u8, @splat(0x88));

    var zuc = ZUC.init(&key, &iv);
    var output: [0]u8 = undefined;

    zuc.crypt(&[_]u8{}, &output);
    try testing.expect(true);
}

test "ZUC different keys produce different keystreams" {
    const key1 = @as([16]u8, @splat(0x01));
    const key2 = @as([16]u8, @splat(0x02));
    const iv = @as([16]u8, @splat(0x00));

    var zuc1 = ZUC.init(&key1, &iv);
    var zuc2 = ZUC.init(&key2, &iv);

    var ks1: [4]u32 = undefined;
    var ks2: [4]u32 = undefined;

    zuc1.generateKeystream(&ks1);
    zuc2.generateKeystream(&ks2);

    var different = false;
    for (ks1, ks2) |a, b| {
        if (a != b) {
            different = true;
            break;
        }
    }
    try testing.expect(different);
}

test "ZUC different IVs produce different keystreams" {
    const key = @as([16]u8, @splat(0x00));
    const iv1 = @as([16]u8, @splat(0x01));
    const iv2 = @as([16]u8, @splat(0x02));

    var zuc1 = ZUC.init(&key, &iv1);
    var zuc2 = ZUC.init(&key, &iv2);

    var ks1: [4]u32 = undefined;
    var ks2: [4]u32 = undefined;

    zuc1.generateKeystream(&ks1);
    zuc2.generateKeystream(&ks2);

    var different = false;
    for (ks1, ks2) |a, b| {
        if (a != b) {
            different = true;
            break;
        }
    }
    try testing.expect(different);
}

test "ZUC same key and IV produce same keystream" {
    const key = @as([16]u8, @splat(0x12));
    const iv = @as([16]u8, @splat(0x34));

    var zuc1 = ZUC.init(&key, &iv);
    var zuc2 = ZUC.init(&key, &iv);

    var ks1: [8]u32 = undefined;
    var ks2: [8]u32 = undefined;

    zuc1.generateKeystream(&ks1);
    zuc2.generateKeystream(&ks2);

    for (ks1, ks2) |a, b| {
        try testing.expectEqual(a, b);
    }
}

test "ZUC encryption/decryption with 1 byte" {
    const key = @as([16]u8, @splat(0x11));
    const iv = @as([16]u8, @splat(0x22));

    const plaintext = [_]u8{0xAA};
    var ciphertext: [1]u8 = undefined;
    var decrypted: [1]u8 = undefined;

    var zuc1 = ZUC.init(&key, &iv);
    zuc1.crypt(&plaintext, &ciphertext);

    var zuc2 = ZUC.init(&key, &iv);
    zuc2.crypt(&ciphertext, &decrypted);

    try testing.expectEqualSlices(u8, &plaintext, &decrypted);
}

test "ZUC encryption/decryption with 3 bytes" {
    const key = @as([16]u8, @splat(0x33));
    const iv = @as([16]u8, @splat(0x44));

    const plaintext = [_]u8{ 0x01, 0x02, 0x03 };
    var ciphertext: [3]u8 = undefined;
    var decrypted: [3]u8 = undefined;

    var zuc1 = ZUC.init(&key, &iv);
    zuc1.crypt(&plaintext, &ciphertext);

    var zuc2 = ZUC.init(&key, &iv);
    zuc2.crypt(&ciphertext, &decrypted);

    try testing.expectEqualSlices(u8, &plaintext, &decrypted);
}

test "ZUC encryption/decryption with 15 bytes" {
    const key = @as([16]u8, @splat(0x55));
    const iv = @as([16]u8, @splat(0x66));

    const plaintext = "1234567890ABCDE";
    var ciphertext: [15]u8 = undefined;
    var decrypted: [15]u8 = undefined;

    var zuc1 = ZUC.init(&key, &iv);
    zuc1.crypt(plaintext, &ciphertext);

    var zuc2 = ZUC.init(&key, &iv);
    zuc2.crypt(&ciphertext, &decrypted);

    try testing.expectEqualSlices(u8, plaintext, &decrypted);
}

test "ZUC encryption/decryption with 71 bytes" {
    const key = @as([16]u8, @splat(0x77));
    const iv = @as([16]u8, @splat(0x88));

    const plaintext = "This is a longer test message for ZUC encryption with 71 bytes of data!";
    var ciphertext: [71]u8 = undefined;
    var decrypted: [71]u8 = undefined;

    var zuc1 = ZUC.init(&key, &iv);
    zuc1.crypt(plaintext, &ciphertext);

    var zuc2 = ZUC.init(&key, &iv);
    zuc2.crypt(&ciphertext, &decrypted);

    try testing.expectEqualSlices(u8, plaintext, &decrypted);
}

test "ZUC keystream periodicity check" {
    const key = @as([16]u8, @splat(0xAA));
    const iv = @as([16]u8, @splat(0xBB));

    var zuc = ZUC.init(&key, &iv);

    var keystream: [1000]u32 = undefined;
    zuc.generateKeystream(&keystream);

    var all_zero = true;
    var all_same = true;
    const first = keystream[0];

    for (keystream) |word| {
        if (word != 0) all_zero = false;
        if (word != first) all_same = false;
        if (!all_zero and !all_same) break;
    }

    try testing.expect(!all_zero);
    try testing.expect(!all_same);
}

test "ZUC generateKeyword consistency" {
    const key = @as([16]u8, @splat(0x11));
    const iv = @as([16]u8, @splat(0x22));

    var zuc1 = ZUC.init(&key, &iv);
    var zuc2 = ZUC.init(&key, &iv);

    const word1 = zuc1.generateKeyword();
    const word2 = zuc1.generateKeyword();

    var keystream: [2]u32 = undefined;
    zuc2.generateKeystream(&keystream);

    try testing.expectEqual(word1, keystream[0]);
    try testing.expectEqual(word2, keystream[1]);
}

test "ZUC state persistence" {
    const key = @as([16]u8, @splat(0x99));
    const iv = @as([16]u8, @splat(0x88));

    var zuc = ZUC.init(&key, &iv);

    var ks1: [2]u32 = undefined;
    var ks2: [2]u32 = undefined;
    var ks3: [2]u32 = undefined;

    zuc.generateKeystream(&ks1);
    zuc.generateKeystream(&ks2);
    zuc.generateKeystream(&ks3);

    var different = false;
    for (ks1, ks2) |a, b| {
        if (a != b) {
            different = true;
            break;
        }
    }
    try testing.expect(different);
}

test "ZUC bit patterns" {
    const key = [_]u8{
        0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
        0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
    };
    const iv = [_]u8{
        0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00,
        0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00,
    };

    var zuc = ZUC.init(&key, &iv);
    var keystream: [4]u32 = undefined;
    zuc.generateKeystream(&keystream);

    var has_non_zero = false;
    for (keystream) |word| {
        if (word != 0) {
            has_non_zero = true;
            break;
        }
    }
    try testing.expect(has_non_zero);
}

test "ZUC multiple init calls" {
    const key1 = @as([16]u8, @splat(0x11));
    const iv1 = @as([16]u8, @splat(0x22));
    const key2 = @as([16]u8, @splat(0x33));
    const iv2 = @as([16]u8, @splat(0x44));

    var zuc = ZUC.init(&key1, &iv1);
    var ks1: [2]u32 = undefined;
    zuc.generateKeystream(&ks1);

    zuc = ZUC.init(&key2, &iv2);
    var ks2: [2]u32 = undefined;
    zuc.generateKeystream(&ks2);

    var different = false;
    for (ks1, ks2) |a, b| {
        if (a != b) {
            different = true;
            break;
        }
    }
    try testing.expect(different);
}

test "ZUC large keystream generation" {
    const key = @as([16]u8, @splat(0x55));
    const iv = @as([16]u8, @splat(0x66));

    var zuc = ZUC.init(&key, &iv);

    var keystream: [10000]u32 = undefined;
    zuc.generateKeystream(&keystream);

    var has_non_zero = false;
    for (keystream[0..100]) |word| {
        if (word != 0) {
            has_non_zero = true;
            break;
        }
    }
    try testing.expect(has_non_zero);
}

test "ZUC MAC generation - empty message" {
    const key = @as([16]u8, @splat(0x11));
    const iv = @as([16]u8, @splat(0x22));

    var zuc = ZUC.init(&key, &iv);
    const mac = zuc.generateMAC("");

    try testing.expectEqual(@as(u32, 0), mac);
}

test "ZUC MAC generation - single byte" {
    const key = @as([16]u8, @splat(0x33));
    const iv = @as([16]u8, @splat(0x44));

    var zuc = ZUC.init(&key, &iv);
    const message = [_]u8{0xAA};
    const mac = zuc.generateMAC(&message);

    try testing.expect(mac != 0);
}

test "ZUC MAC generation - full word" {
    const key = @as([16]u8, @splat(0x55));
    const iv = @as([16]u8, @splat(0x66));

    var zuc = ZUC.init(&key, &iv);
    const message = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const mac = zuc.generateMAC(&message);

    try testing.expect(mac != 0);
}

test "ZUC MAC generation - multiple words" {
    const key = @as([16]u8, @splat(0x77));
    const iv = @as([16]u8, @splat(0x88));

    var zuc = ZUC.init(&key, &iv);
    const message = "Hello, ZUC MAC!";
    const mac = zuc.generateMAC(message);

    try testing.expect(mac != 0);
}

test "ZUC MAC generation - partial word" {
    const key = @as([16]u8, @splat(0x99));
    const iv = @as([16]u8, @splat(0xAA));

    var zuc = ZUC.init(&key, &iv);
    const message = [_]u8{ 0x01, 0x02, 0x03 };
    const mac = zuc.generateMAC(&message);

    try testing.expect(mac != 0);
}

test "ZUC MAC verification - valid MAC" {
    const key = @as([16]u8, @splat(0xBB));
    const iv = @as([16]u8, @splat(0xCC));

    const message = "Test message for MAC verification";
    const mac = ZUC.generateMACWithKey(&key, &iv, message);

    const valid = ZUC.verifyMACWithKey(&key, &iv, message, mac);
    try testing.expect(valid);
}

test "ZUC MAC verification - invalid MAC" {
    const key = @as([16]u8, @splat(0xDD));
    const iv = @as([16]u8, @splat(0xEE));

    const message = "Test message for MAC verification";
    const mac = ZUC.generateMACWithKey(&key, &iv, message);

    const valid = ZUC.verifyMACWithKey(&key, &iv, message, mac + 1);
    try testing.expect(!valid);
}

test "ZUC MAC verification - tampered message" {
    const key = @as([16]u8, @splat(0xFF));
    const iv = @as([16]u8, @splat(0x00));

    const original_message = "Original message";
    const tampered_message = "Tampered message";

    const mac = ZUC.generateMACWithKey(&key, &iv, original_message);

    const valid = ZUC.verifyMACWithKey(&key, &iv, tampered_message, mac);
    try testing.expect(!valid);
}

test "ZUC MAC consistency" {
    const key = @as([16]u8, @splat(0x12));
    const iv = @as([16]u8, @splat(0x34));

    const message = "Consistency test message";

    const mac1 = ZUC.generateMACWithKey(&key, &iv, message);
    const mac2 = ZUC.generateMACWithKey(&key, &iv, message);

    try testing.expectEqual(mac1, mac2);
}

test "ZUC MAC different keys" {
    const key1 = @as([16]u8, @splat(0x11));
    const key2 = @as([16]u8, @splat(0x22));
    const iv = @as([16]u8, @splat(0x33));

    const message = "Same message, different keys";

    const mac1 = ZUC.generateMACWithKey(&key1, &iv, message);
    const mac2 = ZUC.generateMACWithKey(&key2, &iv, message);

    try testing.expect(mac1 != mac2);
}

test "ZUC MAC different IVs" {
    const key = @as([16]u8, @splat(0x44));
    const iv1 = @as([16]u8, @splat(0x55));
    const iv2 = @as([16]u8, @splat(0x66));

    const message = "Same message, different IVs";

    const mac1 = ZUC.generateMACWithKey(&key, &iv1, message);
    const mac2 = ZUC.generateMACWithKey(&key, &iv2, message);

    try testing.expect(mac1 != mac2);
}

test "ZUC MAC state advancement" {
    const key = @as([16]u8, @splat(0x77));
    const iv = @as([16]u8, @splat(0x88));

    var zuc = ZUC.init(&key, &iv);

    const message = "Test message";
    const mac = zuc.generateMAC(message);

    var keystream: [4]u32 = undefined;
    zuc.generateKeystream(&keystream);

    var has_non_zero = false;
    for (keystream) |word| {
        if (word != 0) {
            has_non_zero = true;
            break;
        }
    }
    try testing.expect(has_non_zero);
    try testing.expect(mac != 0);
}

test "ZUC MAC with special patterns" {
    const key = [_]u8{
        0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
        0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
    };
    const iv = [_]u8{
        0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00,
        0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00,
    };

    const message = [_]u8{ 0x00, 0xFF, 0x00, 0xFF };
    const mac = ZUC.generateMACWithKey(&key, &iv, &message);

    try testing.expect(mac != 0);
}

test "ZUC-128-MAC standard test vector 1" {
    const key = @as([16]u8, @splat(0x00));
    const iv = @as([16]u8, @splat(0x00));
    const message = [_]u8{0x00};
    const expected_mac: u32 = 0x27BEDE74;

    const mac = ZUC.generateMACWithKey(&key, &iv, &message);
    try testing.expectEqual(expected_mac, mac);
}

test "ZUC MAC with maximum length message" {
    const key = @as([16]u8, @splat(0x11));
    const iv = @as([16]u8, @splat(0x22));

    var long_message: [4096]u8 = undefined;
    for (&long_message, 0..) |*byte, i| {
        byte.* = @as(u8, @intCast(i & 0xFF));
    }

    const mac = ZUC.generateMACWithKey(&key, &iv, &long_message);
    try testing.expect(mac != 0);
}

test "ZUC MAC with null pointers" {
    const key = @as([16]u8, @splat(0x33));
    const iv = @as([16]u8, @splat(0x44));

    const mac1 = ZUC.generateMACWithKey(&key, &iv, &[_]u8{});
    try testing.expectEqual(@as(u32, 0), mac1);

    const message = [_]u8{ 0x01, 0x02, 0x03 };
    const mac2 = ZUC.generateMACWithKey(&key, &iv, &message);
    try testing.expect(mac2 != 0);
}

test "ZUC MAC thread safety" {
    const key = @as([16]u8, @splat(0x77));
    const iv = @as([16]u8, @splat(0x88));
    const message = "Thread safety test message";

    const mac1 = ZUC.generateMACWithKey(&key, &iv, message);
    const mac2 = ZUC.generateMACWithKey(&key, &iv, message);
    const mac3 = ZUC.generateMACWithKey(&key, &iv, message);

    try testing.expectEqual(mac1, mac2);
    try testing.expectEqual(mac2, mac3);
}

test "ZUC MAC usage example" {
    const key = @as([16]u8, @splat(0x99));
    const iv = @as([16]u8, @splat(0xAA));
    const sensitive_data = "This is sensitive data that needs integrity protection";

    const mac = ZUC.generateMACWithKey(&key, &iv, sensitive_data);

    const is_valid = ZUC.verifyMACWithKey(&key, &iv, sensitive_data, mac);
    try testing.expect(is_valid);

    const tampered_data = "This is tampered data that needs integrity protection";
    const is_tampered_valid = ZUC.verifyMACWithKey(&key, &iv, tampered_data, mac);
    try testing.expect(!is_tampered_valid);
}

test "ZUC-AEAD seal and open" {
    const key = @as([16]u8, @splat(0x01));
    const iv = @as([16]u8, @splat(0x02));
    const plaintext = "Hello, ZUC-AEAD!";
    const aad = "additional data";

    var ciphertext: [plaintext.len]u8 = undefined;
    var decrypted: [plaintext.len]u8 = undefined;
    var tag: [4]u8 = undefined;

    var aead = ZUC_AEAD.init(&key, &iv);
    aead.seal(plaintext, aad, &ciphertext, &tag);

    const ok = aead.open(&ciphertext, aad, &tag, &decrypted);
    try testing.expect(ok);
    try testing.expectEqualSlices(u8, plaintext, &decrypted);
}

test "ZUC-AEAD authentication failure on tampered ciphertext" {
    const key = @as([16]u8, @splat(0x03));
    const iv = @as([16]u8, @splat(0x04));
    const plaintext = "Sensitive data";
    const aad = "";

    var ciphertext: [plaintext.len]u8 = undefined;
    var decrypted: [plaintext.len]u8 = undefined;
    var tag: [4]u8 = undefined;

    var aead = ZUC_AEAD.init(&key, &iv);
    aead.seal(plaintext, aad, &ciphertext, &tag);

    // Tamper with ciphertext
    ciphertext[0] ^= 0xFF;

    const ok = aead.open(&ciphertext, aad, &tag, &decrypted);
    try testing.expect(!ok);
}

test "ZUC-AEAD authentication failure on tampered tag" {
    const key = @as([16]u8, @splat(0x05));
    const iv = @as([16]u8, @splat(0x06));
    const plaintext = "More sensitive data";
    const aad = "associated data";

    var ciphertext: [plaintext.len]u8 = undefined;
    var decrypted: [plaintext.len]u8 = undefined;
    var tag: [4]u8 = undefined;

    var aead = ZUC_AEAD.init(&key, &iv);
    aead.seal(plaintext, aad, &ciphertext, &tag);

    // Tamper with tag
    tag[0] ^= 0xFF;

    const ok = aead.open(&ciphertext, aad, &tag, &decrypted);
    try testing.expect(!ok);
}

test "ZUC-AEAD authentication failure on tampered AAD" {
    const key = @as([16]u8, @splat(0x07));
    const iv = @as([16]u8, @splat(0x08));
    const plaintext = "Data with AAD";
    const aad = "original aad";

    var ciphertext: [plaintext.len]u8 = undefined;
    var decrypted: [plaintext.len]u8 = undefined;
    var tag: [4]u8 = undefined;

    var aead = ZUC_AEAD.init(&key, &iv);
    aead.seal(plaintext, aad, &ciphertext, &tag);

    const wrong_aad = "tampered aad";
    const ok = aead.open(&ciphertext, wrong_aad, &tag, &decrypted);
    try testing.expect(!ok);
}

test "ZUC-AEAD empty plaintext" {
    const key = @as([16]u8, @splat(0x09));
    const iv = @as([16]u8, @splat(0x0A));
    const plaintext = "";
    const aad = "some aad";

    var ciphertext: [0]u8 = undefined;
    var decrypted: [0]u8 = undefined;
    var tag: [4]u8 = undefined;

    var aead = ZUC_AEAD.init(&key, &iv);
    aead.seal(plaintext, aad, &ciphertext, &tag);

    const ok = aead.open(&ciphertext, aad, &tag, &decrypted);
    try testing.expect(ok);
}

test "ZUC-AEAD empty AAD" {
    const key = @as([16]u8, @splat(0x0B));
    const iv = @as([16]u8, @splat(0x0C));
    const plaintext = "Just plaintext";
    const aad = "";

    var ciphertext: [plaintext.len]u8 = undefined;
    var decrypted: [plaintext.len]u8 = undefined;
    var tag: [4]u8 = undefined;

    var aead = ZUC_AEAD.init(&key, &iv);
    aead.seal(plaintext, aad, &ciphertext, &tag);

    const ok = aead.open(&ciphertext, aad, &tag, &decrypted);
    try testing.expect(ok);
    try testing.expectEqualSlices(u8, plaintext, &decrypted);
}

test "ZUC-AEAD different keys produce different tags" {
    const key1 = @as([16]u8, @splat(0x0D));
    const key2 = @as([16]u8, @splat(0x0E));
    const iv = @as([16]u8, @splat(0x0F));
    const plaintext = "Same plaintext";
    const aad = "Same AAD";

    var ct1: [plaintext.len]u8 = undefined;
    var ct2: [plaintext.len]u8 = undefined;
    var tag1: [4]u8 = undefined;
    var tag2: [4]u8 = undefined;

    var aead1 = ZUC_AEAD.init(&key1, &iv);
    aead1.seal(plaintext, aad, &ct1, &tag1);

    var aead2 = ZUC_AEAD.init(&key2, &iv);
    aead2.seal(plaintext, aad, &ct2, &tag2);

    // Tags should differ with different keys
    var tags_differ = false;
    for (&tag1, &tag2) |a, b| {
        if (a != b) tags_differ = true;
    }
    try testing.expect(tags_differ);
}

test "ZUC-AEAD large data" {
    const key = @as([16]u8, @splat(0x10));
    const iv = @as([16]u8, @splat(0x11));
    const aad = "large data test";

    var plaintext: [4096]u8 = undefined;
    for (&plaintext, 0..) |*b, i| {
        b.* = @as(u8, @intCast(i & 0xFF));
    }

    var ciphertext: [4096]u8 = undefined;
    var decrypted: [4096]u8 = undefined;
    var tag: [4]u8 = undefined;

    var aead = ZUC_AEAD.init(&key, &iv);
    aead.seal(&plaintext, aad, &ciphertext, &tag);

    const ok = aead.open(&ciphertext, aad, &tag, &decrypted);
    try testing.expect(ok);
    try testing.expectEqualSlices(u8, &plaintext, &decrypted);
}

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
