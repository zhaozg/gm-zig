//! SM3 hash function, HMAC and the SM3-based KDF/MAC constructions
//! (GM/T 0004-2012).
//!
//! Besides the hash itself the module provides HMAC (RFC 2104), CMAC
//! (`CMAC`, the SP 800-38B construction over the SM3 compression function),
//! HKDF (RFC 5869), PBKDF2 (RFC 2898) and a counter-mode XOF (`Xof`).
//!
//! ```zig
//! const gmlib = @import("gmlib");
//!
//! const digest = gmlib.sm3.hash("abc");
//!
//! // Streaming: feed the message in chunks.
//! var h = gmlib.sm3.SM3.init(.{});
//! h.update("a");
//! h.update("bc");
//! const streamed = h.finalResult();
//! // std.mem.eql(u8, &digest, &streamed) == true
//!
//! const mac = gmlib.sm3.hmac("key", "message");
//!
//! // Key derivation and MAC constructions.
//! const cmac = gmlib.sm3.cmac("key", "message");
//! const prk = gmlib.sm3.hkdfExtract("salt", "input key material");
//! var okm: [42]u8 = undefined;
//! gmlib.sm3.hkdfExpand(&prk, "info", &okm) catch unreachable;
//! ```
//!
//! Errors: `hash`, `hmac` and `cmac` are infallible; the KDF helpers return
//! `KdfError` (`InvalidLength` for an out-of-range output length,
//! `OutOfMemory` for the allocating variants).

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const math = std.math;
const fmt = std.fmt;

const builtin = @import("builtin");
const secure = @import("secure.zig");

/// SM3哈希算法实现 - 严格按照GM/T 0004-2012标准
///
/// Public API errors: none. Every function here is infallible; misuse of the
/// streaming state (calling `final` twice) is a programming error rather than
/// a recoverable condition.
pub const SM3 = struct {
    const Self = @This();

    /// Input block size in bytes.
    pub const block_length = 64;
    /// Digest size in bytes.
    pub const digest_length = 32;
    /// Reserved for compatibility with `std.crypto.hash` style options; empty.
    pub const Options = struct {};

    s: [8]u32,
    buf: [block_length]u8,
    buf_len: u8,
    total_len: u64,

    /// Create a new streaming hash state.
    ///
    /// Errors: none.
    pub fn init(options: Options) Self {
        _ = options;
        return Self{
            .s = [_]u32{
                0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
                0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
            },
            .buf = undefined,
            .buf_len = 0,
            .total_len = 0,
        };
    }

    /// One-shot hash of `b` into `out`.
    ///
    /// Errors: none.
    pub fn hash(b: []const u8, out: *[digest_length]u8, options: Options) void {
        var d = SM3.init(options);
        d.update(b);
        d.final(out);
    }

    /// Absorb more input into the state.
    ///
    /// Errors: none.
    pub fn update(d: *Self, b: []const u8) void {
        d.total_len +%= b.len;
        var off: usize = 0;

        // 如果缓冲区有数据且加上新数据能组成完整块
        if (d.buf_len != 0 and d.buf_len + b.len >= block_length) {
            off = block_length - d.buf_len;
            @memcpy(d.buf[d.buf_len..][0..off], b[0..off]);
            d.compress(&d.buf);
            d.buf_len = 0;
        }

        // 处理完整的64字节块
        while (off + block_length <= b.len) {
            d.compress(b[off..][0..block_length]);
            off += block_length;
        }

        // 保存剩余数据到缓冲区
        const remainder = b[off..];
        if (remainder.len > 0) {
            @memcpy(d.buf[d.buf_len..][0..remainder.len], remainder);
            d.buf_len += @as(u8, @intCast(remainder.len));
        }
    }

    /// Pad, compress, and write the 32-byte digest into `out`.
    ///
    /// Errors: none. The state is spent afterwards; create a new one with
    /// `init` to hash another message.
    pub fn final(d: *Self, out: *[digest_length]u8) void {
        const total_bits = d.total_len * 8;

        // 添加填充位 10000000
        d.buf[d.buf_len] = 0x80;
        d.buf_len += 1;

        // 如果剩余空间不足8字节存放长度，需要新的块
        if (d.buf_len > 56) {
            @memset(d.buf[d.buf_len..], 0);
            d.compress(&d.buf);
            @memset(d.buf[0..56], 0);
        } else {
            @memset(d.buf[d.buf_len..56], 0);
        }

        // 在最后8字节写入消息长度(大端序)
        mem.writeInt(u64, d.buf[56..64], total_bits, .big);
        d.compress(&d.buf);

        // 输出哈希值(大端序)
        for (d.s, 0..) |state, i| {
            mem.writeInt(u32, out[4 * i ..][0..4], state, .big);
        }
    }

    /// Pad, compress, and return the 32-byte digest.
    ///
    /// Errors: none.
    pub fn finalResult(d: *Self) [digest_length]u8 {
        var result: [digest_length]u8 = undefined;
        d.final(&result);
        return result;
    }

    fn compress(d: *Self, block: *const [block_length]u8) void {
        var w: [68]u32 = undefined;
        var w1: [64]u32 = undefined;

        // 消息字加载 - 大端序 (unrolled)
        comptime var j = 0;
        inline while (j < 16) : (j += 1) {
            w[j] = mem.readInt(u32, block[j * 4 ..][0..4], .big);
        }

        // 消息扩展 (unrolled)
        comptime var j_ext = 16;
        inline while (j_ext < 68) : (j_ext += 1) {
            w[j_ext] = p1(w[j_ext - 16] ^ w[j_ext - 9] ^ math.rotl(u32, w[j_ext - 3], 15)) ^
                math.rotl(u32, w[j_ext - 13], 7) ^ w[j_ext - 6];
        }

        // 计算W' (unrolled)
        comptime var j_w1 = 0;
        inline while (j_w1 < 64) : (j_w1 += 1) {
            w1[j_w1] = w[j_w1] ^ w[j_w1 + 4];
        }

        // 初始化工作变量 (A,B,C,D,E,F,G,H)
        var a = d.s[0];
        var b = d.s[1];
        var c = d.s[2];
        var dd = d.s[3]; // 重命名为dd避免与d冲突
        var e = d.s[4];
        var f = d.s[5];
        var g = d.s[6];
        var h = d.s[7];

        // 64轮迭代 - 完全展开 (unrolled)
        comptime var j_round = 0;
        inline while (j_round < 64) : (j_round += 1) {
            const t_j = if (j_round < 16) @as(u32, 0x79CC4519) else @as(u32, 0x7A879D8A);
            const shift = @as(u5, @intCast(j_round % 32));
            const ss1 = math.rotl(u32, math.rotl(u32, a, 12) +% e +% math.rotl(u32, t_j, shift), 7);
            const ss2 = ss1 ^ math.rotl(u32, a, 12);

            const ff_j = if (j_round < 16) a ^ b ^ c else (a & b) | (a & c) | (b & c);
            const gg_j = if (j_round < 16) e ^ f ^ g else (e & f) | (~e & g);

            const tt1 = ff_j +% dd +% ss2 +% w1[j_round];
            const tt2 = gg_j +% h +% ss1 +% w[j_round];

            // 正确的工作变量更新顺序
            dd = c; // D = C
            c = math.rotl(u32, b, 9); // C = B <<< 9
            b = a; // B = A
            a = tt1; // A = TT1
            h = g; // H = G
            g = math.rotl(u32, f, 19); // G = F <<< 19
            f = e; // F = E
            e = p0(tt2); // E = P0(TT2)
        }

        // 更新哈希值
        d.s[0] ^= a;
        d.s[1] ^= b;
        d.s[2] ^= c;
        d.s[3] ^= dd;
        d.s[4] ^= e;
        d.s[5] ^= f;
        d.s[6] ^= g;
        d.s[7] ^= h;
    }

    // 置换函数P0
    inline fn p0(x: u32) u32 {
        return x ^ math.rotl(u32, x, 9) ^ math.rotl(u32, x, 17);
    }

    // 置换函数P1
    inline fn p1(x: u32) u32 {
        return x ^ math.rotl(u32, x, 15) ^ math.rotl(u32, x, 23);
    }

    fn write(self: *Self, bytes: []const u8) !usize {
        self.update(bytes);
        return bytes.len;
    }
};

/// One-shot SM3 hash of `b`, returning the 32-byte digest.
///
/// Errors: none.
pub fn hash(b: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    SM3.hash(b, &out, .{});
    return out;
}

/// HMAC-SM3 (RFC 2104 construction built on SM3).
///
/// `key` may be any length; keys longer than the 64-byte SM3 block size are
/// hashed down first. The key-derived pads and the inner digest are cleared
/// before returning.
///
/// Errors: none.
pub fn hmac(key: []const u8, message: []const u8) [SM3.digest_length]u8 {
    var k: [SM3.block_length]u8 = undefined;
    defer secure.zero(&k);
    if (key.len > SM3.block_length) {
        SM3.hash(key, k[0..SM3.digest_length], .{});
        @memset(k[SM3.digest_length..], 0);
    } else {
        @memcpy(k[0..key.len], key);
        @memset(k[key.len..], 0);
    }

    var o_key_pad: [SM3.block_length]u8 = undefined;
    defer secure.zero(&o_key_pad);
    var i_key_pad: [SM3.block_length]u8 = undefined;
    defer secure.zero(&i_key_pad);
    for (k, 0..) |b, i| {
        o_key_pad[i] = b ^ 0x5c;
        i_key_pad[i] = b ^ 0x36;
    }

    // inner = SM3(i_key_pad || message)
    var inner = SM3.init(.{});
    defer secure.zeroValue(SM3, &inner);
    inner.update(i_key_pad[0..]);
    inner.update(message);
    var inner_hash: [SM3.digest_length]u8 = undefined;
    defer secure.zero(&inner_hash);
    inner.final(&inner_hash);

    // outer = SM3(o_key_pad || inner_hash)
    var outer = SM3.init(.{});
    defer secure.zeroValue(SM3, &outer);
    outer.update(o_key_pad[0..]);
    outer.update(inner_hash[0..]);
    var out: [SM3.digest_length]u8 = undefined;
    outer.final(&out);

    return out;
}

// ---------------------------------------------------------------------------
// Multi-buffer hashing (SIMD across messages)
// ---------------------------------------------------------------------------

/// Number of messages hashed in parallel by [`hashMany`]: sixteen lanes when
/// the target has 512-bit integer vectors (AVX-512F), eight when it has
/// 256-bit ones (AVX2), four otherwise (SSE2, NEON, WASM `v128`). The choice
/// is made at compile time from the target's CPU features; the code is the
/// same portable `@Vector` code either way, so a target without vector
/// support still computes the right answer (just without the speed-up).
pub const simd_lanes: usize = switch (builtin.cpu.arch) {
    .x86_64, .x86 => if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f))
        16
    else if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx2))
        8
    else
        4,
    else => 4,
};

/// One compression function over `L` independent messages.
///
/// Each of `a..h` and each message-schedule word is an `L`-lane vector, so one
/// pass of the round function advances `L` hashes at once.
fn compressVec(comptime L: usize, s: *[8]@Vector(L, u32), blocks: *const [L][SM3.block_length]u8) void {
    @setEvalBranchQuota(40_000);
    const V = @Vector(L, u32);

    const rotl = struct {
        inline fn call(x: V, comptime k: u5) V {
            const kk: u6 = k;
            if (kk == 0) return x;
            const l: @Vector(L, u5) = @splat(@intCast(kk));
            const r: @Vector(L, u5) = @splat(@intCast(32 - kk));
            return (x << l) | (x >> r);
        }
    }.call;
    const p0v = struct {
        inline fn call(x: V) V {
            return x ^ rotl(x, 9) ^ rotl(x, 17);
        }
    }.call;
    const p1v = struct {
        inline fn call(x: V) V {
            return x ^ rotl(x, 15) ^ rotl(x, 23);
        }
    }.call;

    var w: [68]V = undefined;
    var w1: [64]V = undefined;

    inline for (0..16) |j| {
        var lane: [L]u32 = undefined;
        inline for (0..L) |i| lane[i] = mem.readInt(u32, blocks[i][j * 4 ..][0..4], .big);
        w[j] = lane;
    }
    inline for (16..68) |j| {
        w[j] = p1v(w[j - 16] ^ w[j - 9] ^ rotl(w[j - 3], 15)) ^ rotl(w[j - 13], 7) ^ w[j - 6];
    }
    inline for (0..64) |j| w1[j] = w[j] ^ w[j + 4];

    var a = s[0];
    var b = s[1];
    var c = s[2];
    var dd = s[3];
    var e = s[4];
    var f = s[5];
    var g = s[6];
    var h = s[7];

    inline for (0..64) |j| {
        const t_j: V = @splat(if (j < 16) @as(u32, 0x79CC4519) else @as(u32, 0x7A879D8A));
        const ss1 = rotl(rotl(a, 12) +% e +% rotl(t_j, @intCast(j % 32)), 7);
        const ss2 = ss1 ^ rotl(a, 12);

        const ff_j = if (j < 16) a ^ b ^ c else (a & b) | (a & c) | (b & c);
        const gg_j = if (j < 16) e ^ f ^ g else (e & f) | (~e & g);

        const tt1 = ff_j +% dd +% ss2 +% w1[j];
        const tt2 = gg_j +% h +% ss1 +% w[j];

        dd = c;
        c = rotl(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl(f, 19);
        f = e;
        e = p0v(tt2);
    }

    s[0] ^= a;
    s[1] ^= b;
    s[2] ^= c;
    s[3] ^= dd;
    s[4] ^= e;
    s[5] ^= f;
    s[6] ^= g;
    s[7] ^= h;
}

/// Pad `msg` (length `len`) and return its last one or two blocks.
///
/// `tail[0..n]` are the 64-byte blocks to compress after the message's full
/// blocks; `n` is 1 or 2.
fn paddedTail(msg: []const u8, tail: *[2][SM3.block_length]u8) usize {
    const len = msg.len;
    const full = len - (len % SM3.block_length);
    const rest = len - full;
    const nblocks: usize = if (rest + 9 <= SM3.block_length) 1 else 2;

    var i: usize = 0;
    while (i < nblocks) : (i += 1) {
        tail[i] = @splat(0);
        const lo = i * SM3.block_length;
        if (rest > lo) {
            const n = @min(SM3.block_length, rest - lo);
            @memcpy(tail[i][0..n], msg[full + lo ..][0..n]);
        }
    }
    // 0x80 terminator right after the message, 64-bit big-endian bit length at
    // the end of the last block.
    const term_off = rest % SM3.block_length;
    tail[term_off / SM3.block_length][term_off % SM3.block_length] = 0x80;
    mem.writeInt(u64, tail[nblocks - 1][SM3.block_length - 8 ..][0..8], @as(u64, len) * 8, .big);
    return nblocks;
}

/// Hash `L` messages of the same length with one vectorised compression
/// function, writing their digests to `out`.
fn hashVec(comptime L: usize, msgs: *const [L][]const u8, out: *[L][SM3.digest_length]u8) void {
    const V = @Vector(L, u32);
    const iv = [8]u32{ 0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e };

    var s: [8]V = undefined;
    for (0..8) |j| s[j] = @splat(iv[j]);

    const len = msgs[0].len;
    const nfull = len / SM3.block_length;
    var b: usize = 0;
    while (b < nfull) : (b += 1) {
        var blocks: [L][SM3.block_length]u8 = undefined;
        inline for (0..L) |i| @memcpy(&blocks[i], msgs[i][b * SM3.block_length ..][0..SM3.block_length]);
        compressVec(L, &s, &blocks);
    }

    var tails: [L][2][SM3.block_length]u8 = undefined;
    var ntail: [L]usize = undefined;
    for (0..L) |i| ntail[i] = paddedTail(msgs[i], &tails[i]);
    // Equal lengths imply equal tail block counts.
    var t: usize = 0;
    while (t < ntail[0]) : (t += 1) {
        var blocks: [L][SM3.block_length]u8 = undefined;
        for (0..L) |i| blocks[i] = tails[i][t];
        compressVec(L, &s, &blocks);
    }

    for (0..8) |j| {
        const lanes: [L]u32 = s[j];
        for (out, 0..) |*o, i| mem.writeInt(u32, o[4 * j ..][0..4], lanes[i], .big);
    }
}

/// Hash many messages of the same length, `simd_lanes` at a time, with a
/// vectorised compression function (`@Vector(simd_lanes, u32)`).
///
/// Every message must have the same length, so that all lanes run the same
/// sequence of padding blocks; `out.len` must equal `messages.len`. When the
/// message count is not a multiple of `simd_lanes`, the trailing group is
/// padded with copies of the last message and the extra results are dropped.
///
/// This is the batch path: for a single message use [`hash`] or [`SM3`].
///
/// Errors: `InvalidInput` when `messages.len != out.len` or the message
/// lengths differ. An empty `messages` slice does nothing.
pub fn hashMany(messages: []const []const u8, out: [][SM3.digest_length]u8) KdfError!void {
    if (messages.len != out.len) return error.InvalidInput;
    if (messages.len == 0) return;

    const len = messages[0].len;
    for (messages) |m| {
        if (m.len != len) return error.InvalidInput;
    }

    const L = simd_lanes;
    var i: usize = 0;
    while (i < messages.len) : (i += L) {
        var group: [L][]const u8 = undefined;
        for (0..L) |k| group[k] = if (i + k < messages.len) messages[i + k] else messages[messages.len - 1];
        var digests: [L][SM3.digest_length]u8 = undefined;
        hashVec(L, &group, &digests);
        const n = @min(L, messages.len - i);
        for (0..n) |k| out[i + k] = digests[k];
    }
}

/// Errors returned by the key-derivation helpers in this module.
///
/// The names follow the library-wide `GmError` taxonomy in `src/root.zig`.
pub const KdfError = error{
    /// An output length was zero or larger than the construction allows
    /// (255 * 32 bytes for HKDF-Expand).
    InvalidLength,
    /// An argument was syntactically fine but unusable, e.g. `iterations == 0`
    /// for PBKDF2.
    InvalidInput,
    /// Allocation of the output buffer failed.
    OutOfMemory,
};

/// CMAC over the SM3 compression function.
///
/// GM/T 0004-2012 standardises SM3 and HMAC only; this is the CMAC structure
/// of NIST SP 800-38B instantiated over the SM3 compression function `CF`
/// used as a 512-bit-block keyed PRF:
///
/// ```text
/// F_K(M) = CF(K, M)              K: 256-bit key, M: 512-bit block
/// L      = F_K(0^512)
/// K1     = L·x, K2 = L·x²        doubling in GF(2^256), reduction 0x87
/// X_0    = 0^256
/// X_i    = F_K(M_i ⊕ (X_{i-1} ‖ 0^256))
/// ```
///
/// The last block is XORed with `K1 ‖ 0^256` when the message is a non-empty
/// multiple of 64 bytes and with `K2 ‖ 0^256` after `10*` padding otherwise;
/// the MAC is the final 256-bit `X_n`.
///
/// The key may have any length: keys shorter than the 64-byte block are
/// zero-padded and longer keys are replaced by `SM3(key)` first (as HMAC
/// does). For a CMAC over a real block cipher interoperable with other
/// implementations see `sm4.SM4_CMAC`.
///
/// ```zig
/// const mac = gmlib.sm3.cmac("key", "message");
/// ```
///
/// Errors: none.
pub const CMAC = struct {
    const Self = @This();

    /// MAC length in bytes (32, the SM3 digest length).
    pub const mac_length = SM3.digest_length;
    /// Input block length in bytes (64).
    pub const block_length = SM3.block_length;

    k: [mac_length]u8,
    k1: [mac_length]u8,
    k2: [mac_length]u8,
    state: [mac_length]u8,
    buf: [block_length]u8,
    buf_len: u8,

    /// Create a CMAC state for `key` and derive the subkeys.
    ///
    /// Errors: none.
    pub fn init(key: []const u8) Self {
        var kb: [block_length]u8 = @splat(0);
        defer secure.zero(&kb);
        if (key.len <= block_length) {
            @memcpy(kb[0..key.len], key);
        } else {
            SM3.hash(key, kb[0..mac_length], .{});
        }

        const zeros: [block_length]u8 = @splat(0);
        var l = fKeyed(kb[0..mac_length], &zeros);
        defer secure.zero(&l);

        var self: Self = .{
            .k = kb[0..mac_length].*,
            .k1 = dbl(l),
            .k2 = undefined,
            .state = @splat(0),
            .buf = undefined,
            .buf_len = 0,
        };
        self.k2 = dbl(self.k1);
        return self;
    }

    /// Absorb more input into the state.
    ///
    /// Errors: none.
    pub fn update(self: *Self, b: []const u8) void {
        var rest = b;
        while (rest.len > 0) {
            // Only flush a full buffer when more data follows, so the final
            // block can be told apart as complete or partial in `final`.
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

    /// Finish and write the 32-byte MAC into `out`.
    ///
    /// Errors: none. The state is spent afterwards; create a new one with
    /// `init` to authenticate another message.
    pub fn final(self: *Self, out: *[mac_length]u8) void {
        const complete = self.buf_len == block_length;
        if (!complete) {
            self.buf[self.buf_len] = 0x80;
            @memset(self.buf[self.buf_len + 1 ..], 0);
        }
        self.processBlock(&self.buf, if (complete) &self.k1 else &self.k2);
        out.* = self.state;
    }

    /// Finish and return the 32-byte MAC.
    ///
    /// Errors: none.
    pub fn finalResult(self: *Self) [mac_length]u8 {
        var out: [mac_length]u8 = undefined;
        self.final(&out);
        return out;
    }

    /// Overwrite the key, subkeys and chaining state with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *Self) void {
        secure.zero(&self.k);
        secure.zero(&self.k1);
        secure.zero(&self.k2);
        secure.zero(&self.state);
        secure.zeroValue(@TypeOf(self.*), self);
    }

    fn processBlock(self: *Self, block: *const [block_length]u8, subkey: ?*const [mac_length]u8) void {
        var m = block.*;
        defer secure.zero(&m);
        for (0..mac_length) |i| {
            m[i] ^= self.state[i];
            if (subkey) |sk| m[i] ^= sk[i];
        }
        self.state = fKeyed(&self.k, &m);
    }

    /// `F_K(M) = CF(K, M)`: run the SM3 compression function with the chaining
    /// value `key` and the message block `block`.
    fn fKeyed(key: []const u8, block: *const [block_length]u8) [mac_length]u8 {
        var d = SM3.init(.{});
        defer secure.zeroValue(SM3, &d);
        for (0..8) |i| {
            d.s[i] = mem.readInt(u32, key[4 * i ..][0..4], .big);
        }
        d.compress(block);
        var out: [mac_length]u8 = undefined;
        for (d.s, 0..) |word, i| {
            mem.writeInt(u32, out[4 * i ..][0..4], word, .big);
        }
        return out;
    }

    /// `v·x` in GF(2^256) with the SP 800-38B reduction constant `0x87`.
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

/// One-shot CMAC-SM3 of `message` under `key`, 32 bytes.
///
/// See [`CMAC`] for the construction.
///
/// Errors: none.
pub fn cmac(key: []const u8, message: []const u8) [CMAC.mac_length]u8 {
    var ctx = CMAC.init(key);
    defer ctx.zeroize();
    ctx.update(message);
    return ctx.finalResult();
}

/// HKDF-Extract with SM3 (RFC 5869): `PRK = HMAC-SM3(salt, IKM)`.
///
/// An empty `salt` is replaced by 32 zero bytes, as RFC 5869 prescribes.
///
/// Errors: none.
pub fn hkdfExtract(salt: []const u8, ikm: []const u8) [SM3.digest_length]u8 {
    if (salt.len == 0) {
        const zeros: [SM3.digest_length]u8 = @splat(0);
        return hmac(&zeros, ikm);
    }
    return hmac(salt, ikm);
}

/// HKDF-Expand with SM3 (RFC 5869): fill `out` with OKM derived from `prk`.
///
/// Errors: `InvalidLength` when `out.len` is zero or greater than
/// `255 * 32` bytes.
pub fn hkdfExpand(prk: *const [SM3.digest_length]u8, info: []const u8, out: []u8) KdfError!void {
    if (out.len == 0 or out.len > 255 * SM3.digest_length) return error.InvalidLength;

    var t: [SM3.digest_length]u8 = @splat(0);
    defer secure.zero(&t);
    var t_len: usize = 0;
    var counter: u8 = 1;
    var offset: usize = 0;

    while (offset < out.len) : (counter += 1) {
        // T(i) = HMAC-SM3(PRK, T(i-1) || info || counter)
        const ctr = [_]u8{counter};
        t = hmacStream(prk, &[_][]const u8{ t[0..t_len], info, &ctr });
        t_len = SM3.digest_length;

        const n = @min(t.len, out.len - offset);
        @memcpy(out[offset..][0..n], t[0..n]);
        offset += n;
    }
}

/// HKDF with SM3 (RFC 5869) — extract, then expand — as a newly allocated
/// `okm_len`-byte buffer.
///
/// The returned buffer is key material; clear it with `secure.zero` before
/// freeing it.
///
/// Errors: `InvalidLength` (`okm_len` zero or greater than `255 * 32`),
/// `OutOfMemory`.
pub fn hkdf(allocator: std.mem.Allocator, salt: []const u8, ikm: []const u8, info: []const u8, okm_len: usize) KdfError![]u8 {
    if (okm_len == 0 or okm_len > 255 * SM3.digest_length) return error.InvalidLength;

    var prk = hkdfExtract(salt, ikm);
    defer secure.zero(&prk);

    const out = try allocator.alloc(u8, okm_len);
    errdefer {
        secure.zero(out);
        allocator.free(out);
    }
    try hkdfExpand(&prk, info, out);
    return out;
}

/// PBKDF2 with HMAC-SM3 (RFC 2898 / RFC 8018), writing the derived key into
/// `out`.
///
/// Errors: `InvalidInput` when `iterations == 0`, `InvalidLength` when
/// `out.len` is zero or larger than `(2^32 - 1) * 32` bytes.
pub fn pbkdf2Into(password: []const u8, salt: []const u8, iterations: usize, out: []u8) KdfError!void {
    if (iterations == 0) return error.InvalidInput;
    if (out.len == 0 or out.len > 0xFFFF_FFFF * SM3.digest_length) return error.InvalidLength;

    var block_index: u32 = 1;
    var offset: usize = 0;
    while (offset < out.len) : (block_index += 1) {
        var u: [SM3.digest_length]u8 = undefined;
        defer secure.zero(&u);
        var t: [SM3.digest_length]u8 = undefined;
        defer secure.zero(&t);

        var be: [4]u8 = undefined;
        mem.writeInt(u32, &be, block_index, .big);
        // U_1 = PRF(password, salt || INT_32_BE(block_index))
        u = hmacStream(password, &[_][]const u8{ salt, &be });
        t = u;

        var i: usize = 1;
        while (i < iterations) : (i += 1) {
            u = hmac(password, &u);
            for (&t, u) |*tb, ub| tb.* ^= ub;
        }

        const n = @min(t.len, out.len - offset);
        @memcpy(out[offset..][0..n], t[0..n]);
        offset += n;
    }
}

/// PBKDF2 with HMAC-SM3 (RFC 2898 / RFC 8018) as a newly allocated
/// `dk_len`-byte buffer.
///
/// The returned buffer is key material; clear it with `secure.zero` before
/// freeing it.
///
/// Errors: `InvalidInput` (`iterations == 0`), `InvalidLength` (`dk_len` zero
/// or larger than `(2^32 - 1) * 32`), `OutOfMemory`.
pub fn pbkdf2(allocator: std.mem.Allocator, password: []const u8, salt: []const u8, iterations: usize, dk_len: usize) KdfError![]u8 {
    if (iterations == 0) return error.InvalidInput;
    if (dk_len == 0 or dk_len > 0xFFFF_FFFF * SM3.digest_length) return error.InvalidLength;

    const out = try allocator.alloc(u8, dk_len);
    errdefer {
        secure.zero(out);
        allocator.free(out);
    }
    try pbkdf2Into(password, salt, iterations, out);
    return out;
}

/// HMAC-SM3 over the concatenation of `parts` (no allocation).
fn hmacStream(key: []const u8, parts: []const []const u8) [SM3.digest_length]u8 {
    var k: [SM3.block_length]u8 = @splat(0);
    defer secure.zero(&k);
    if (key.len > SM3.block_length) {
        SM3.hash(key, k[0..SM3.digest_length], .{});
    } else {
        @memcpy(k[0..key.len], key);
    }

    var ipad: [SM3.block_length]u8 = undefined;
    defer secure.zero(&ipad);
    var opad: [SM3.block_length]u8 = undefined;
    defer secure.zero(&opad);
    for (k, 0..) |b, i| {
        ipad[i] = b ^ 0x36;
        opad[i] = b ^ 0x5c;
    }

    var inner = SM3.init(.{});
    defer secure.zeroValue(SM3, &inner);
    inner.update(&ipad);
    for (parts) |p| inner.update(p);
    var inner_hash: [SM3.digest_length]u8 = undefined;
    defer secure.zero(&inner_hash);
    inner.final(&inner_hash);

    var outer = SM3.init(.{});
    defer secure.zeroValue(SM3, &outer);
    outer.update(&opad);
    outer.update(&inner_hash);
    var out: [SM3.digest_length]u8 = undefined;
    outer.final(&out);
    return out;
}

/// Extendable-output function built on SM3 in counter mode.
///
/// GM/T 0004-2012 does not define an XOF, so this is the SM2 key-derivation
/// construction of GM/T 0003.4-2012 turned into a sponge-like interface: the
/// message is hashed once (`Z = SM3(message)`) and the output stream is
/// `SM3(Z ‖ INT_32_BE(ctr))` for `ctr = 1, 2, ...`, which can be squeezed in
/// arbitrarily many chunks.
///
/// ```zig
/// var xof = gmlib.sm3.Xof.init(.{});
/// xof.update("input");
/// var out: [48]u8 = undefined;
/// xof.squeeze(&out);
/// ```
///
/// Errors: none.
pub const Xof = struct {
    const Self = @This();

    /// Bytes produced per squeezed block (32).
    pub const block_length = SM3.digest_length;

    hasher: SM3,
    z: [SM3.digest_length]u8,
    block: [SM3.digest_length]u8,
    counter: u32,
    block_len: u8,
    started: bool,

    /// Create a new XOF state.
    ///
    /// Errors: none.
    pub fn init(options: SM3.Options) Self {
        return .{
            .hasher = SM3.init(options),
            .z = undefined,
            .block = undefined,
            .counter = 0,
            .block_len = 0,
            .started = false,
        };
    }

    /// Absorb more input. Must not be called after the first `squeeze`.
    ///
    /// Errors: none.
    pub fn update(self: *Self, b: []const u8) void {
        self.hasher.update(b);
    }

    /// Write the next `out.len` bytes of the output stream, continuing the
    /// stream across calls.
    ///
    /// Errors: none.
    pub fn squeeze(self: *Self, out: []u8) void {
        if (!self.started) {
            self.hasher.final(&self.z);
            self.started = true;
        }

        var offset: usize = 0;
        while (offset < out.len) {
            if (self.block_len == 0) {
                self.counter +%= 1;
                var h = SM3.init(.{});
                defer secure.zeroValue(SM3, &h);
                h.update(&self.z);
                var be: [4]u8 = undefined;
                mem.writeInt(u32, &be, self.counter, .big);
                h.update(&be);
                h.final(&self.block);
                self.block_len = SM3.digest_length;
            }
            const n = @min(@as(usize, self.block_len), out.len - offset);
            const start = SM3.digest_length - @as(usize, self.block_len);
            @memcpy(out[offset..][0..n], self.block[start..][0..n]);
            offset += n;
            self.block_len -= @intCast(n);
        }
    }

    /// Overwrite the internal state with zeros.
    ///
    /// Errors: none.
    pub fn zeroize(self: *Self) void {
        secure.zeroValue(@TypeOf(self.*), self);
        secure.zeroValue(SM3, &self.hasher);
        secure.zero(&self.z);
        secure.zero(&self.block);
    }
};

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
