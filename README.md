# GM-Zig

[![CI](https://github.com/zhaozg/gm-zig/workflows/CI/badge.svg)](https://github.com/zhaozg/gm-zig/actions)
[![Zig Version](https://img.shields.io/badge/zig-0.17.1-blue.svg)](https://ziglang.org/download/)
[![Repository Size](https://img.shields.io/github/repo-size/zhaozg/gm-zig)](https://github.com/zhaozg/gm-zig)
[![Last Commit](https://img.shields.io/github/last-commit/zhaozg/gm-zig)](https://github.com/zhaozg/gm-zig/commits/main)
[![Issues](https://img.shields.io/github/issues/zhaozg/gm-zig)](https://github.com/zhaozg/gm-zig/issues)
[![Pull Requests](https://img.shields.io/github/issues-pr/zhaozg/gm-zig)](https://github.com/zhaozg/gm-zig/pulls)

An implementation of the Chinese National Cryptographic Standards (GM/T) algorithms in Zig.

## 📋 Implementation Status

This is a work-in-progress implementation intended for study, prototyping, and integration work. It has not been independently audited and is not production-ready.

- **ZUC, SM2, SM3, SM4, SM9**: Implemented and covered by the test suite. The SM9 tests include GM/T 0044-2016 known-answer and compliance cases.
- **Tests**: `zig build test` currently passes on Zig 0.17.1 (310 tests in this checkout). Passing tests do not imply complete standards conformance or security.
- **Standards**: The code follows the GM/T specifications where implemented, but no third-party conformance or security certification has been performed.
- **Performance**: See [docs/performance.md](docs/performance.md) for the current ReleaseFast SM9 measurements.
- **ZUC modes**: See [docs/zuc.md](docs/zuc.md) for ZUC-128/256, EEA3, and EIA3 usage.
- **Security properties**: [docs/security.md](docs/security.md) — what is wiped, what is constant-time, what is not.
- **Getting started**: [docs/quickstart.md](docs/quickstart.md) — a five-minute tour with compilable examples.
- **Architecture / standards / interop**: [docs/architecture.md](docs/architecture.md), [docs/standards.md](docs/standards.md), [docs/interop.md](docs/interop.md).
- **Releases**: [CHANGELOG.md](CHANGELOG.md) and [RELEASE.md](RELEASE.md).
- **Known gaps**: See [ROADMAP.md](ROADMAP.md) for the open work.

Do not use this library to protect production secrets without an independent security review.

## 📖 Description

GM-Zig is an implementation of the Guomi (国密) cryptographic algorithms specified in the Chinese National Standards. This library provides implementations of SM2, SM3, SM4, SM9, and ZUC algorithms based on their respective standards.

The code uses Zig's compile-time checks and, in authentication paths, constant-time comparison and selection helpers. Those invariants are checked in CI by `scripts/ct_lint.sh` and `test "Constant-time properties"`; the remaining branches that may depend on data values are listed in [docs/security.md](docs/security.md).

## ✨ Features

- **🔒 ZUC Stream Cipher**
  - 128-bit block size with 128-bit key (GM/T 0001.1-2012)
  - 128-EEA3: The encryption algorithm using ZUC. (GM/T 0001.2-2012)
  - 128-EIA3: The integrity algorithm using ZUC. (GM/T 0001.3-2012)
  - ZUC-256: 256-bit key / 184-bit IV stream cipher and 32/64/128-bit MAC.

- **🔐 SM2 Elliptic Curve Cryptography**
  - Digital signature algorithm (GM/T 0003.2-2012)
  - Key exchange protocol (GM/T 0003.3-2012)
  - Public key encryption algorithm (GM/T 0003.4-2012)
  - ASN.1 DER encoding/decoding support
  - Key pair generation and encoding helpers
  - PKCS#8 private keys and SPKI public keys (DER/PEM, byte-compatible with OpenSSL)
  - X.509 v3 certificates and PKCS#10 requests (build, parse, verify), CRL parsing
  - `subjectAltName` / hostname matching (`verifyHostName`, RFC 6125), shared with `std.crypto.Certificate`
  - Multi-buffer hashing (`sm3.hashMany`): 4 or 8 messages in one `@Vector` pass, lane count from the target's CPU features
  - SM2-with-SM3 (`1.2.156.10197.1.501`), interoperable with OpenSSL and GmSSL

- **🔗 SM3 Cryptographic Hash Function**
  - 256-bit hash output (GM/T 0004-2012)
  - HMAC support
  - CMAC (SP 800-38B structure over the SM3 compression function)
  - HKDF (RFC 5869) and PBKDF2 (RFC 2898) with HMAC-SM3
  - Counter-mode XOF (`sm3.Xof`)
  - Streaming hash computation

- **🔒 SM4 Block Cipher**
  - 128-bit block size with 128-bit key (GM/T 0002-2012)
  - Multiple operation modes:
    - **ECB** (Electronic Codebook Mode)
    - **CBC** (Cipher Block Chaining Mode)
    - **CTR** (Counter Mode) - supports non-block-aligned data
    - **CFB** / **OFB** (Cipher/Output Feedback, SP 800-38A)
    - **GCM** (Galois/Counter Mode) - authenticated encryption, table-driven GHASH
    - **CCM** (Counter with CBC-MAC, RFC 3610) - authenticated encryption
    - **XTS** (XEX-based Tweaked-codebook mode) - disk encryption
  - **Key wrap** (RFC 3394) and **CMAC** (SP 800-38B)
  - T-table optimization
  - Performance varies by operation mode and system configuration

- **📦 Formats**
  - `gmlib.der` / `gmlib.pem`: ASN.1 DER and PEM codecs used by the key,
    certificate and request types
  - Interoperability is checked against OpenSSL (keys, certificates, CRLs,
    requests, SM4 modes) and GmSSL (SM9 signatures) — see
    [docs/interop.md](docs/interop.md)

- **⚡ Implementation and Testing Notes**
  - Written in Zig and built with runtime safety checks in Debug and ReleaseSafe modes
  - Benchmarks are available via `zig build bench`; no comparison against other implementations is made here
  - Some primitives use constant-time comparison or selection; coverage is not independently verified
  - Selective secure clearing exists (notably in SM9 helpers), but it does not yet cover all key material
  - Test suite includes standard vectors, round trips, and negative cases

## 🚀 Quick Start

### Prerequisites

- Zig 0.17.x
- Git (for cloning the repository)

Benchmarks use zBench 0.15.0.

### Installation

Clone the repository and add it to your project:

```bash
git clone https://github.com/zhaozg/gm-zig.git
cd gm-zig
```

Add to your `build.zig.zon`:

```zig
.{
    .name = "your-project",
    .version = "0.1.0",
    .dependencies = .{
        .gmlib = .{
            .path = "path/to/gm-zig",
        },
    },
}
```

### Basic Usage

A full, runnable tour (SM2/SM3/SM4/SM9/ZUC) is in
[docs/quickstart.md](docs/quickstart.md). The essentials:

```zig
const std = @import("std");
const gmlib = @import("gmlib");

pub fn main(init: std.process.Init) !void {
    const io = init.io;          // used for randomness (nonces, key generation)
    const allocator = init.gpa;

    // SM3
    const digest = gmlib.sm3.hash("Hello, GM-Zig!");

    // SM4-GCM (AEAD): 12-byte nonce, 16-byte tag, returns false on a bad tag
    const key = @as([16]u8, @splat(0x01));
    const nonce = @as([12]u8, @splat(0));
    const gcm = gmlib.sm4.SM4_GCM.init(&key);
    var sealed: [5]u8 = undefined;
    var tag: [16]u8 = undefined;
    var opened: [5]u8 = undefined;
    gcm.encrypt(&nonce, "hello", "", &sealed, &tag);
    const ok_gcm = gcm.decrypt(&nonce, &sealed, "", &tag, &opened);

    // SM2: key pair + signature
    var key_pair = try gmlib.sm2.KeyPair.generate(io);
    defer key_pair.zeroize();
    const options = gmlib.sm2.signature.SignatureOptions{};
    const sig = try gmlib.sm2.signature.sign(io, "hello", key_pair.private_key, key_pair.public_key, options);
    const ok_sig = try gmlib.sm2.signature.verify("hello", sig, key_pair.public_key, options);

    // SM2: public-key encryption (C1C2C3 by default, .c1c3c2 for the other order)
    const ct = try gmlib.sm2.encryption.encrypt(io, allocator, "hello", key_pair.public_key, .c1c3c2);
    defer ct.deinit(allocator);
    const pt = try gmlib.sm2.encryption.decrypt(allocator, ct, key_pair.private_key);
    defer {
        gmlib.secure.zero(pt);
        allocator.free(pt);
    }

    std.debug.print("sm3={x} sm4-gcm={} sm2-sig={} pt={s}\n", .{ digest, ok_gcm, ok_sig, pt });
}
```

### Building and Testing

```bash
# Build the library and the demo CLI (zig-out/bin/gm)
zig build

# Run all tests (integration + property + fuzz corpus + SM9 perf guards)
zig build test --summary all

# Run the demo application
zig build run

# Generate the HTML API documentation (zig-out/docs/api/index.html)
zig build docs

# Benchmarks: build, then pass arguments to the installed binary
zig build bench
./zig-out/bin/bench --list
./zig-out/bin/bench --filter SM3
./zig-out/bin/bench --json > bench.json     # machine-readable, for perf_check.py
```

> **Note:** the build system does not forward `--` arguments to the benchmark
> step, so filters are passed to `./zig-out/bin/bench` directly. Options:
> `-f, --filter <pattern>`, `-l, --list`, `--json`, `-h, --help`.

Additional build steps:

```bash
zig build docs        # HTML API docs (Zig autodoc)
zig build test-bin    # install the test binary as zig-out/bin/gm-tests
zig build coverage    # run the suite under kcov -> coverage-out/ (needs kcov)
zig build valgrind    # allocator-heavy tests under valgrind (Linux)
zig build fuzz        # build the -ffuzz instrumented test binary
zig build -Dtarget=wasm32-freestanding   # WASM exports (src/wasm.zig)
zig build -Dtarget=wasm32-wasi           # WASI build
```

Static checks (all run in CI):

```bash
zig fmt --check build.zig src
bash scripts/check_version.sh      # build.zig.zon / src/version.zig / CHANGELOG.md
bash scripts/ct_lint.sh            # constant-time invariants
bash scripts/security_lint.sh      # RNG choke point, no debug output, wipe helpers
python3 scripts/doc_lint.py        # every public declaration documented
python3 scripts/perf_check.py --current bench.json --baseline bench-baseline.json
```

## 📚 API Documentation

Generated HTML documentation for the whole `gmlib` module:

```bash
zig build docs        # -> zig-out/docs/api/index.html
```

Every public declaration carries a doc comment (`python3 scripts/doc_lint.py`
fails the build if one goes missing), and the code samples in the module doc
comments are compiled and run as tests (`src/test/doc_examples_test.zig`).

### SM2 Digital Signature

```zig
const io = init.io; // std.process.Init.io

// Generate a key pair
var key_pair = try gmlib.sm2.KeyPair.generate(io);
defer key_pair.zeroize();

// Options: default user ID is "1234567812345678"; `.precomputed` signs a 32-byte hash
const options = gmlib.sm2.signature.SignatureOptions{ .user_id = "alice@example.com", .hash_type = .sm3 };

const sig = try gmlib.sm2.signature.sign(io, "Important message", key_pair.private_key, key_pair.public_key, options);
const is_valid = try gmlib.sm2.signature.verify("Important message", sig, key_pair.public_key, options);

// Raw encoding is R || S (64 bytes); DER is available through sm2.utils
const raw = sig.toBytes();
const der = try gmlib.sm2.utils.encodeSignatureDER(allocator, sig.r, sig.s);
defer allocator.free(der);
const decoded = try gmlib.sm2.utils.decodeSignatureDER(der); // .{ .r, .s }
```

### SM2 Key Exchange

```zig
var alice_ctx = try gmlib.sm2.key_exchange.KeyExchangeContext.init(
    io, .initiator, alice.private_key, alice.public_key, "alice@company.com",
);
defer alice_ctx.deinit();

var bob_ctx = try gmlib.sm2.key_exchange.KeyExchangeContext.init(
    io, .responder, bob.private_key, bob.public_key, "bob@company.com",
);
defer bob_ctx.deinit();

const alice_result = try gmlib.sm2.key_exchange.keyExchangeInitiator(
    allocator,
    &alice_ctx,
    bob.public_key,
    bob_ctx.ephemeral_public, // ra / rb come from the peer's context
    "bob@company.com",
    32,   // key length
    true, // with key confirmation
);
defer alice_result.deinit(allocator);

const bob_result = try gmlib.sm2.key_exchange.keyExchangeResponder(
    allocator,
    &bob_ctx,
    alice.public_key,
    alice_ctx.ephemeral_public,
    "alice@company.com",
    32,
    true,
);
defer bob_result.deinit(allocator);

// Both sides derive the same key
std.debug.assert(std.mem.eql(u8, alice_result.shared_key, bob_result.shared_key));
```

### SM2 Encryption

```zig
// Keys (io is only needed to draw the ephemeral nonce)
var key_pair = try gmlib.sm2.KeyPair.generate(io);
defer key_pair.zeroize();

// Encrypt: C1C2C3 (GM/T 0003.4 order) or .c1c3c2
const ciphertext = try gmlib.sm2.encryption.encrypt(io, allocator, "Confidential data", key_pair.public_key, .c1c2c3);
defer ciphertext.deinit(allocator);

// Decrypt (returns error.InvalidMac if C3 does not match)
const decrypted = try gmlib.sm2.encryption.decrypt(allocator, ciphertext, key_pair.private_key);
defer {
    gmlib.secure.zero(decrypted);
    allocator.free(decrypted);
}
```

### SM3 Hash Function

```zig
const hash = gmlib.sm3.hash("Hello, World!");

// Streaming
var hasher = gmlib.sm3.SM3.init(.{});
hasher.update("Hello, ");
hasher.update("World!");
const stream_hash = hasher.finalResult();
std.debug.assert(std.mem.eql(u8, &hash, &stream_hash));

// With options / HMAC
var out: [32]u8 = undefined;
gmlib.sm3.SM3.hash("Hello, World!", &out, .{});
const mac = gmlib.sm3.hmac("key", "message");
```

### SM4 Block Cipher

```zig
const key = @as([16]u8, @splat(0x01));

// ECB (16-byte aligned)
const ecb = gmlib.sm4.SM4_ECB.init(&key);
const plaintext = @as([32]u8, @splat(0x42));
var ciphertext: [32]u8 = undefined;
var decrypted: [32]u8 = undefined;
ecb.encrypt(&plaintext, &ciphertext);
ecb.decrypt(&ciphertext, &decrypted);

// CBC (16-byte aligned, stateful IV)
const iv = @as([16]u8, @splat(0));
var cbc = gmlib.sm4.SM4_CBC.init(&key, &iv);
cbc.encrypt(&plaintext, &ciphertext);
cbc = gmlib.sm4.SM4_CBC.init(&key, &iv); // reset the IV to decrypt
cbc.decrypt(&ciphertext, &decrypted);

// CTR (any length, no padding)
var ctr = gmlib.sm4.SM4_CTR.init(&key, &iv);
const data = "Any length message";
var encrypted: [data.len]u8 = undefined;
var decrypted_data: [data.len]u8 = undefined;
ctr.encrypt(data, &encrypted);
ctr = gmlib.sm4.SM4_CTR.init(&key, &iv); // reset the counter
ctr.decrypt(&encrypted, &decrypted_data);

// GCM (AEAD: 12-byte nonce, 16-byte tag, returns false on tag mismatch)
const gcm = gmlib.sm4.SM4_GCM.init(&key);
const nonce = @as([12]u8, @splat(0));
const aad = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
var tag: [16]u8 = undefined;
var sealed: [32]u8 = undefined;
var opened: [32]u8 = undefined;
gcm.encrypt(&nonce, &plaintext, &aad, &sealed, &tag);
const valid = gcm.decrypt(&nonce, &sealed, &aad, &tag, &opened);

// XTS (disk encryption, 32-byte key, 16-byte aligned, tweak = sector number)
const xts_key = @as([32]u8, @splat(0));
const xts = gmlib.sm4.SM4_XTS.init(&xts_key);
const sector = @as([512]u8, @splat(0));
var encrypted_sector: [512]u8 = undefined;
var decrypted_sector: [512]u8 = undefined;
xts.encrypt(0, &sector, &encrypted_sector);
xts.decrypt(0, &encrypted_sector, &decrypted_sector);
```

## 🤝 Contributing

We welcome contributions to GM-Zig! Here's how you can help:

### Getting Started

1. **Fork the repository** on GitHub
2. **Clone your fork** locally:
   ```bash
   git clone https://github.com/your-username/gm-zig.git
   cd gm-zig
   ```
3. **Create a feature branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```

### Development Guidelines

- **Code Style**: Follow Zig's official style guide
- **Testing**: Add tests for new features and ensure all existing tests pass
- **Documentation**: Update documentation for API changes
- **Performance**: Consider performance implications of changes
- **Security**: Ensure cryptographic implementations maintain constant-time properties where required

### Testing

```bash
# Everything (integration + property + fuzz corpus + SM9 perf guards)
zig build test --summary all

# One file directly (it has to be its own test binary)
zig test src/leak_check.zig

# Line coverage (needs kcov) / leak check (Linux, needs valgrind)
zig build coverage
zig build valgrind

# Fuzz-instrumented test binary (std.testing.fuzz harnesses)
zig build fuzz
```

Test layout: `src/test/*_test.zig` holds the vector and API tests,
`property_test.zig` the fixed-seed property tests, `fuzz_test.zig` the
`std.testing.fuzz` harnesses (the embedded corpus runs in every `zig build
test`), `sm9_perf_test.zig` the SM9 timeout guards, `doc_examples_test.zig` the
code samples from the module doc comments, and `src/leak_check.zig` the
allocator-heavy paths used by the valgrind step. See
[docs/architecture.md](docs/architecture.md) and
[docs/quickstart.md](docs/quickstart.md).

### Pull Request Process

1. **Ensure tests pass**: Run `zig build test` and fix any failures
2. **Update documentation**: Include relevant documentation updates
3. **Describe changes**: Provide a clear description of what your PR does
4. **Link issues**: Reference any related issues in your PR description
5. **Request review**: Tag maintainers for review

### Reporting Issues

When reporting bugs or requesting features:

- **Use issue templates** when available
- **Provide clear reproduction steps** for bugs
- **Include system information** (Zig version, OS, etc.)
- **Add relevant code samples** or test cases

### Code of Conduct

Please be respectful and constructive in all interactions. We strive to maintain an welcoming environment for all contributors.

## 🙏 Acknowledgments

This project builds upon the foundation of cryptographic research and standards development. We extend our gratitude to:

- The Chinese Association for Cryptologic Research for developing the GM/T standards
- The Zig community for creating an excellent systems programming language
- All contributors who have helped improve this library
- Security researchers who emphasize the importance of constant-time implementations

**Special Recognition**:
- Glory to Copilot, Claude, DeepSeek-R1 and Qwen3 for their assistance in the development and refinement of this cryptographic library, After v0.1.0, Glory to DeepSeek-v4-flash.
- The security-related work in this repository is not a substitute for independent review or certification

---

## 📜 License

No LICENSE file is currently included in this repository. Add an explicit license before redistributing or using this code in a product.

## 🔗 Links

- [Official Zig Website](https://ziglang.org/)
- [Chinese Cryptographic Standards](http://www.gmbz.org.cn/)
- [Project Issues](https://github.com/zhaozg/gm-zig/issues)
- [Project Wiki](https://github.com/zhaozg/gm-zig/wiki)
