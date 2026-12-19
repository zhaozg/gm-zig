const std = @import("std");
const zbench = @import("zbench");
const gmlib = @import("root.zig");

const sm3_bench = @import("bench/sm3.zig");
const sm4_bench = @import("bench/sm4.zig");
const zuc_bench = @import("bench/zuc.zig");
const sm2_bench = @import("bench/sm2.zig");
const sm9_bench = @import("bench/sm9.zig");

/// Entry point of the `bench` tool: parses `--filter` / `--list` and runs the zBench suite.
pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const stdout: std.Io.File = .stdout();
    var stdout_w = stdout.writerStreaming(io, &.{});
    const writer: *std.Io.Writer = &stdout_w.interface;

    var filter: ?[]const u8 = null;
    var list_only = false;
    var json_output = false;

    {
        var args_iter = try init.minimal.args.iterateAllocator(allocator);
        defer args_iter.deinit();

        // Skip the first arg (program name)
        _ = args_iter.next();

        while (args_iter.next()) |arg| {
            if (std.mem.eql(u8, arg, "--filter") or std.mem.eql(u8, arg, "-f")) {
                filter = args_iter.next() orelse {
                    std.log.err("Expected a filter pattern after --filter", .{});
                    std.process.exit(1);
                };
            } else if (std.mem.eql(u8, arg, "--list") or std.mem.eql(u8, arg, "-l")) {
                list_only = true;
            } else if (std.mem.eql(u8, arg, "--json")) {
                json_output = true;
            } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
                try printUsage();
                return;
            } else {
                std.log.err("Unknown argument: {s}", .{arg});
                try printUsage();
                std.process.exit(1);
            }
        }
    }

    var bench = zbench.Benchmark.init(allocator, .{});
    defer bench.deinit();

    try addAllBenchmarks(&bench);

    if (list_only) {
        try listBenchmarks(bench, filter);
        return;
    }

    if (filter) |f| {
        filterBenchmarks(&bench, f);
        if (bench.benchmarks.items.len == 0) {
            std.log.err("No benchmarks match filter: {s}\n", .{f});
            std.process.exit(1);
        }
    }

    // Machine-readable output for `scripts/perf_check.py` (performance
    // regression detection in CI): one JSON document with every benchmark's
    // timing statistics.
    if (json_output) {
        try runJson(bench, io, writer);
        return;
    }

    // 获取当前日期时间
    const now_ts = std.Io.Timestamp.now(io, .real);
    const epoch_seconds: i64 = @intCast(@divTrunc(now_ts.nanoseconds, @as(i96, @intCast(std.time.ns_per_s))));
    const epoch_day = std.time.epoch.EpochSeconds{ .secs = @intCast(epoch_seconds) };
    const year_and_day = epoch_day.getEpochDay().calculateYearDay();
    const month_and_day = year_and_day.calculateMonthDay();
    const day_seconds = epoch_day.getDaySeconds();

    // 获取系统信息（CPU、OS等）
    const sysinfo = zbench.getSystemInfo() catch |err| blk: {
        writer.print("[警告] 无法获取系统信息: {}\n", .{err}) catch {};
        break :blk null;
    };

    // 获取编译优化模式
    const optimize_mode = @import("builtin").mode;
    const mode_str = switch (optimize_mode) {
        .Debug => "Debug",
        .ReleaseSafe => "ReleaseSafe",
        .ReleaseFast => "ReleaseFast",
        .ReleaseSmall => "ReleaseSmall",
    };

    writer.print(
        \\╔══════════════════════════════════════════╗
        \\║       gm-zig 基准测试工具 (zbench)       ║
        \\╚══════════════════════════════════════════╝
        \\测试时间: {d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}
        \\优化模式: {s}
        \\
    , .{
        year_and_day.year,
        month_and_day.month.numeric(),
        month_and_day.day_index + 1,
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
        day_seconds.getSecondsIntoMinute(),
        mode_str,
    }) catch {};

    // 打印系统信息
    if (sysinfo) |info| {
        writer.print(
            \\
            \\系统信息:
            \\  操作系统: {s}
            \\  CPU:      {s}
            \\  核心数:   {d}
            \\  内存:     {Bi:.3}
            \\
            \\性能数据:
            \\
        , .{
            info.platform,
            info.cpu,
            info.cpu_cores,
            info.memory_total,
        }) catch {};
    }

    try bench.run(io, stdout);
}

/// Emit all benchmark results as one compact JSON document, one line per
/// benchmark (the raw per-run samples are summarized, not included):
///
/// ```json
/// {
///   "tool": "gm-zig bench",
///   "version": "0.1.0",
///   "optimize": "ReleaseFast",
///   "cpu": "AMD EPYC 7763 64-Core Processor",
///   "benchmarks": [
///     {"name":"SM3 hash 64B  ","unit":"ns","runs":100000,"mean":469,"stddev":938,"min":428,"max":168628,"p75":447,"p99":635,"p995":707}
///   ]
/// }
/// ```
///
/// `scripts/perf_check.py` reads this to detect performance regressions. The
/// `cpu` field is there because CI's `ubuntu-latest` is a pool of different
/// machines: a run on another CPU moves every row by 20-30% in both
/// directions, so the comparison has to say so rather than call it a
/// regression.
fn runJson(bench: zbench.Benchmark, io: std.Io, writer: *std.Io.Writer) !void {
    const cpu: []const u8 = if (zbench.getSystemInfo()) |info| info.cpu else |_| "unknown";
    try writer.print(
        \\{{
        \\  "tool": "gm-zig bench",
        \\  "version": "{s}",
        \\  "optimize": "{s}",
        \\  "cpu": "{f}",
        \\  "benchmarks": [
        \\
    , .{ gmlib.version_string, @tagName(@import("builtin").mode), std.ascii.hexEscape(cpu, .lower) });

    var iter = try bench.iterator();
    var first = true;
    while (try iter.next(io)) |step| switch (step) {
        .progress => {},
        .result => |result| {
            defer result.deinit();
            const stats = try zbench.statistics.Statistics(u64).init(result.readings.timings_ns);
            if (!first) try writer.writeAll(",\n");
            first = false;
            try writer.print(
                "    {{\"name\": \"{f}\", \"unit\": \"ns\", \"runs\": {d}, \"mean\": {d}, \"stddev\": {d}, \"min\": {d}, \"max\": {d}, \"p75\": {d}, \"p99\": {d}, \"p995\": {d}}}",
                .{
                    std.ascii.hexEscape(result.name, .lower),
                    result.readings.timings_ns.len,
                    stats.mean,
                    stats.stddev,
                    stats.min,
                    stats.max,
                    stats.percentiles.p75,
                    stats.percentiles.p99,
                    stats.percentiles.p995,
                },
            );
        },
    };

    try writer.writeAll("\n  ]\n}\n");
}

fn printUsage() !void {
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const stderr = std.Io.File.stderr();
    var w = stderr.writerStreaming(io, &.{});
    try w.interface.writeAll(
        \\Usage: bench [options]
        \\
        \\Options:
        \\  -f, --filter <pattern>    Run only benchmarks whose name contains the given pattern
        \\  -l, --list                List all available benchmarks (optionally filtered)
        \\      --json                Print the results as one JSON document (for perf_check.py)
        \\  -h, --help                Show this help message
        \\
        \\Examples:
        \\  bench --filter SM3        Run only SM3 benchmarks
        \\  bench --filter SM4        Run only SM4 benchmarks
        \\  bench --filter "SM2 sign" Run only SM2 signing benchmarks
        \\  bench --list              List all benchmarks
        \\  bench --list --filter ZUC List ZUC benchmarks
        \\  bench --json > out.json   Machine-readable results for regression checks
        \\
    );
}

fn listBenchmarks(bench: zbench.Benchmark, filter: ?[]const u8) !void {
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const stdout = std.Io.File.stdout();
    var w = stdout.writerStreaming(io, &.{});
    try w.interface.writeAll("Available benchmarks:\n");
    try w.interface.writeAll("---------------------\n");
    for (bench.benchmarks.items) |item| {
        if (filter) |f| {
            if (std.mem.indexOf(u8, item.name, f) == null) continue;
        }
        try w.interface.print("  {s}\n", .{item.name});
    }
}

fn filterBenchmarks(bench: *zbench.Benchmark, filter: []const u8) void {
    var i: usize = 0;
    while (i < bench.benchmarks.items.len) {
        const name = bench.benchmarks.items[i].name;
        if (std.mem.indexOf(u8, name, filter) == null) {
            _ = bench.benchmarks.swapRemove(i);
        } else {
            i += 1;
        }
    }
}

fn addAllBenchmarks(bench: *zbench.Benchmark) !void {
    // SM3 benchmarks
    try bench.add("SM3 hash 64B  ", sm3_bench.benchSm3Hash64B, .{});
    try bench.add("SM3 hash 1K   ", sm3_bench.benchSm3Hash1K, .{});
    try bench.add("SM3 hash 64K  ", sm3_bench.benchSm3Hash64K, .{});
    try bench.add("SM3 hash 1M   ", sm3_bench.benchSm3Hash1M, .{});
    try bench.add("SM3 hash 10M  ", sm3_bench.benchSm3Hash10M, .{});
    try bench.add("SM3 CMAC 1K   ", sm3_bench.benchSm3Cmac1K, .{});
    try bench.add("SM3 many 1K   ", sm3_bench.benchSm3HashMany1K, .{});
    try bench.add("SM3 PBKDF2 4k ", sm3_bench.benchSm3Pbkdf2, .{});

    // SM4 benchmarks
    try bench.add("SM4 ECB E 16B ", sm4_bench.benchSm4EcbEncrypt16B, .{});
    try bench.add("SM4 ECB D 16B ", sm4_bench.benchSm4EcbDecrypt16B, .{});
    try bench.add("SM4 ECB E 1K  ", sm4_bench.benchSm4EcbEncrypt1K, .{});
    try bench.add("SM4 ECB D 1K  ", sm4_bench.benchSm4EcbDecrypt1K, .{});
    try bench.add("SM4 ECB E 64K ", sm4_bench.benchSm4EcbEncrypt64K, .{});
    try bench.add("SM4 ECB D 64K ", sm4_bench.benchSm4EcbDecrypt64K, .{});
    try bench.add("SM4 ECB E 1M  ", sm4_bench.benchSm4EcbEncrypt1M, .{});
    try bench.add("SM4 ECB D 1M  ", sm4_bench.benchSm4EcbDecrypt1M, .{});

    // SM4 additional mode benchmarks
    try bench.add("SM4 CBC E 1K   ", sm4_bench.benchSm4CbcEncrypt1K, .{});
    try bench.add("SM4 CBC D 1K   ", sm4_bench.benchSm4CbcDecrypt1K, .{});
    try bench.add("SM4 CTR E 1K   ", sm4_bench.benchSm4CtrEncrypt1K, .{});
    try bench.add("SM4 CTR D 1K   ", sm4_bench.benchSm4CtrDecrypt1K, .{});
    try bench.add("SM4 CTR E 64K  ", sm4_bench.benchSm4CtrEncrypt64K, .{});
    try bench.add("SM4 CTR D 64K  ", sm4_bench.benchSm4CtrDecrypt64K, .{});
    try bench.add("SM4 GCM 1K     ", sm4_bench.benchSm4GcmSeal1K, .{});
    try bench.add("SM4 GCM 64K    ", sm4_bench.benchSm4GcmSeal64K, .{});
    try bench.add("SM4 XTS E 1K   ", sm4_bench.benchSm4XtsEncrypt1K, .{});
    try bench.add("SM4 XTS D 1K   ", sm4_bench.benchSm4XtsDecrypt1K, .{});
    try bench.add("SM4 XTS E 64K  ", sm4_bench.benchSm4XtsEncrypt64K, .{});
    try bench.add("SM4 XTS D 64K  ", sm4_bench.benchSm4XtsDecrypt64K, .{});
    try bench.add("SM4 CCM 1K     ", sm4_bench.benchSm4CcmSeal1K, .{});
    try bench.add("SM4 CMAC 1K    ", sm4_bench.benchSm4Cmac1K, .{});
    try bench.add("SM4 KW 32B     ", sm4_bench.benchSm4KwWrap32B, .{});

    // ZUC benchmarks
    try bench.add("ZUC key stream ", zuc_bench.benchZucKeystream, .{});
    try bench.add("ZUC crypt 1K   ", zuc_bench.benchZucCrypt1K, .{});
    try bench.add("ZUC crypt 64K  ", zuc_bench.benchZucCrypt64K, .{});
    try bench.add("ZUC crypt 1M   ", zuc_bench.benchZucCrypt1M, .{});
    try bench.add("ZUC MAC 16B    ", zuc_bench.benchZucMac16B, .{});
    try bench.add("ZUC MAC 4K     ", zuc_bench.benchZucMac4K, .{});
    try bench.add("ZUC AEAD 1K    ", zuc_bench.benchZucAeadSeal1K, .{});
    try bench.add("ZUC AEAD 64K   ", zuc_bench.benchZucAeadSeal64K, .{});

    // SM2 benchmarks
    try bench.add("SM2 key gen    ", sm2_bench.benchSm2KeyGen, .{});
    try bench.add("SM2 sign small ", sm2_bench.benchSm2SignSmall, .{});
    try bench.add("SM2 sign med   ", sm2_bench.benchSm2SignMedium, .{});
    try bench.add("SM2 sign cache ", sm2_bench.benchSm2SignCached, .{});
    try bench.add("SM2 verify sml ", sm2_bench.benchSm2VerifySmall, .{});
    try bench.add("SM2 verify med ", sm2_bench.benchSm2VerifyMedium, .{});
    try bench.add("SM2 digest sml ", sm2_bench.benchSm2DigestSmall, .{});
    try bench.add("SM2 digest med ", sm2_bench.benchSm2DigestMedium, .{});
    try bench.add("SM2 enc small  ", sm2_bench.benchSm2EncryptSmall, .{});
    try bench.add("SM2 enc med    ", sm2_bench.benchSm2EncryptMedium, .{});
    try bench.add("SM2 dec small  ", sm2_bench.benchSm2DecryptSmall, .{});
    try bench.add("SM2 dec med    ", sm2_bench.benchSm2DecryptMedium, .{});
    // SM9 standard benchmarks
    try bench.add("SM9 pairing    ", sm9_bench.benchSm9Pairing, .{});
    try bench.add("SM9 key extract", sm9_bench.benchSm9KeyExtractSign, .{});
    try bench.add("SM9 sign       ", sm9_bench.benchSm9Sign, .{});
    try bench.add("SM9 verify     ", sm9_bench.benchSm9Verify, .{});
    try bench.add("SM9 encrypt    ", sm9_bench.benchSm9Encrypt, .{});
    try bench.add("SM9 decrypt    ", sm9_bench.benchSm9Decrypt, .{});
}
