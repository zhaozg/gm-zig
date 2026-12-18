const std = @import("std");
const builtin = @import("builtin");

comptime {
    if (builtin.zig_version.major != 0 or builtin.zig_version.minor != 17) {
        @compileError("Zig 0.17.x is required");
    }
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // WASM targets: `wasm32-wasi` runs the normal source tree (CLI included),
    // `wasm32-freestanding` uses the raw exports in `src/wasm.zig`. A
    // freestanding module has no threads or file system, so the benchmark
    // harness (which needs `std.Io.Threaded`) is only built for hosted targets.
    const is_wasm = target.result.cpu.arch == .wasm32;
    const is_freestanding_wasm = is_wasm and target.result.os.tag == .freestanding;

    const lib_mod = b.addModule("gmlib", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const main_src = if (is_freestanding_wasm)
        b.path("src/wasm.zig")
    else
        b.path("src/main.zig");

    const exe_mod = b.createModule(.{
        .root_source_file = main_src,
        .target = target,
        .optimize = optimize,
    });
    exe_mod.addImport("gmlib", lib_mod);

    const exe = b.addExecutable(.{
        .name = "gm",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    if (is_wasm) {
        exe.rdynamic = true;
        exe.root_module.link_libc = false;
        exe.root_module.single_threaded = true;
    }

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());

    const run_step = b.step("run", "Run the app");
    run_step.dependOn(&run_cmd.step);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/test.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_mod.addImport("gmlib", lib_mod); // 确保测试模块也能访问gmlib

    const tests = b.addTest(.{
        .root_module = test_mod,
    });
    tests.root_module.addImport("gmlib", lib_mod);
    tests.root_module.addIncludePath(.{ .cwd_relative = "src" });

    const run_tests = b.addRunArtifact(tests); // 创建运行步骤

    const test_step = b.step("test", "Run tests");
    // 确保所有测试都运行
    test_step.dependOn(&run_tests.step);

    // Library-root tests (src/root.zig): these assert invariants that need the
    // `gmlib` module itself, which the test module above cannot reference
    // without duplicating files across modules.
    const lib_tests = b.addTest(.{
        .root_module = lib_mod,
    });
    const run_lib_tests = b.addRunArtifact(lib_tests);
    test_step.dependOn(&run_lib_tests.step);

    // ---------------------------------------------------------------------
    // Test executable: `zig build test-bin` installs the same test binary to
    // zig-out/bin/gm-tests so external tools (valgrind, kcov) can drive it.
    // ---------------------------------------------------------------------
    const test_bin_step = b.step("test-bin", "Install the test executable to zig-out/bin/gm-tests");
    const install_tests = b.addInstallArtifact(tests, .{ .dest_sub_path = "gm-tests" });
    test_bin_step.dependOn(&install_tests.step);

    // ---------------------------------------------------------------------
    // Fuzzing: `zig build fuzz` builds the same tests with the compiler's
    // builtin-fuzzer instrumentation (`std.testing.fuzz` harnesses live in
    // src/test/fuzz_test.zig) as zig-out/bin/gm-tests-fuzz. A plain
    // `zig build test` runs those harnesses over their embedded corpus, which
    // is what CI does; the instrumented binary is for fuzzer-driven runs.
    // ---------------------------------------------------------------------
    const fuzz_step = b.step("fuzz", "Build the fuzz-instrumented test binary (zig-out/bin/gm-tests-fuzz)");
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("src/test.zig"),
        .target = target,
        .optimize = optimize,
        .fuzz = true,
    });
    fuzz_mod.addImport("gmlib", lib_mod);
    fuzz_mod.addIncludePath(.{ .cwd_relative = "src" });
    const fuzz_tests = b.addTest(.{ .root_module = fuzz_mod });
    const install_fuzz_tests = b.addInstallArtifact(fuzz_tests, .{ .dest_sub_path = "gm-tests-fuzz" });
    fuzz_step.dependOn(&install_fuzz_tests.step);

    // ---------------------------------------------------------------------
    // API documentation: `zig build docs` -> zig-out/docs/api/index.html
    // ---------------------------------------------------------------------
    const docs_step = b.step("docs", "Generate HTML API documentation into zig-out/docs/api");
    const docs_obj = b.addObject(.{
        .name = "gmlib",
        .root_module = lib_mod,
    });
    const install_docs = b.addInstallDirectory(.{
        .source_dir = docs_obj.getEmittedDocs(),
        .install_dir = .prefix,
        .install_subdir = "docs/api",
    });
    docs_step.dependOn(&install_docs.step);

    // ---------------------------------------------------------------------
    // Memory-leak check: `zig build valgrind` runs the allocator-heavy subset
    // (`src/leak_check.zig`) under valgrind's leak checker. Linux only
    // (valgrind is not available on macOS/Windows); `std.testing.allocator`
    // already reports leaks in the normal test run, this adds the
    // system-allocator view.
    //
    // The test binary is built for a baseline x86-64 CPU, not the host's: a
    // native build uses whatever the host supports, and valgrind emulates far
    // less than a modern CPU offers, so the guest dies with SIGILL before the
    // leak checker sees anything. On the GitHub runners (AMD EPYC 9V45, i.e.
    // znver5) `@bitReverse(u128)` in SM4-GCM's `blockToPoly` was lowered to
    // `vgf2p8affineqb` (GFNI), and the host also enables AVX-512 (zmm). This
    // is a correctness check, not a benchmark, so the baseline cost is free.
    // ---------------------------------------------------------------------
    const valgrind_step = b.step("valgrind", "Run the allocator-heavy tests under valgrind --leak-check=full (Linux)");
    const leak_target = if (target.result.cpu.arch == .x86_64)
        b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = target.result.os.tag,
            .abi = target.result.abi,
            .cpu_model = .baseline,
        })
    else
        target;
    const leak_mod = b.createModule(.{
        .root_source_file = b.path("src/leak_check.zig"),
        .target = leak_target,
        .optimize = optimize,
    });
    const leak_tests = b.addTest(.{ .root_module = leak_mod });
    const run_valgrind = b.addSystemCommand(&.{
        "valgrind",
        "--error-exitcode=1",
        "--leak-check=full",
        "--show-leak-kinds=definite,indirect",
        "--errors-for-leak-kinds=definite,indirect",
        "--quiet",
    });
    run_valgrind.addArtifactArg(leak_tests);
    valgrind_step.dependOn(&run_valgrind.step);

    // ---------------------------------------------------------------------
    // Coverage: `zig build coverage` runs the whole test suite under kcov and
    // writes an HTML report to coverage-out/ (needs `kcov` on PATH).
    // ---------------------------------------------------------------------
    const coverage_step = b.step("coverage", "Run the test suite under kcov (needs kcov on PATH)");
    // kcov matches these comma-separated patterns against the path recorded in
    // the debug info (relative patterns match the absolute path), and it does
    // not allow include- and exclude-patterns together - so the library files
    // are listed explicitly and `src/test/`, `src/bench*` are left out.
    const kcov = b.addSystemCommand(&.{
        "kcov",
        "--include-pattern=src/sm2/,src/sm9/,src/sm3.zig,src/sm4.zig,src/zuc.zig,src/secure.zig,src/random.zig,src/common.zig,src/root.zig,src/version.zig",
        "coverage-out",
    });
    kcov.addArtifactArg(tests);
    coverage_step.dependOn(&kcov.step);

    if (is_freestanding_wasm) {
        // No benchmark harness for freestanding WASM (see the note above).
        const bench_step = b.step("bench", "Run zbench performance benchmarks (native targets only)");
        const no_bench = b.addFail("zig build bench is not available for freestanding WASM targets");
        bench_step.dependOn(&no_bench.step);
        return;
    }

    // Add bench tool using zBench 0.15.
    const zbench_dep = b.dependency("zbench", .{
        .target = target,
        .optimize = optimize,
    });

    const bench_mod = b.createModule(.{
        .root_source_file = b.path("src/bench.zig"),
        .target = target,
        .optimize = optimize,
    });
    bench_mod.addImport("gmlib", lib_mod);
    bench_mod.addImport("zbench", zbench_dep.module("zbench"));

    const bench_exe = b.addExecutable(.{
        .name = "bench",
        .root_module = bench_mod,
    });
    b.installArtifact(bench_exe);

    const bench_cmd = b.addRunArtifact(bench_exe);
    bench_cmd.step.dependOn(b.getInstallStep());

    const bench_step = b.step("bench", "Run zbench performance benchmarks");
    bench_step.dependOn(&bench_cmd.step);
}
