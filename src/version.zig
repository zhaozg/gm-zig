//! Library version information (semantic versioning).
//!
//! `build.zig.zon` holds the version the Zig package manager sees; this file
//! is the in-code copy used by `gmlib.version`, `gmlib.getVersion`, the
//! per-algorithm modules (`sm2.version`, `sm4.version`, ...), the `gm` CLI and
//! the WASM exports. The two must be kept equal — `scripts/check_version.sh`
//! (run in CI) fails if `build.zig.zon` and `version.current` disagree.
//!
//! ```zig
//! const std = @import("std");
//! const gmlib = @import("gmlib");
//!
//! std.debug.print("gmlib {s}\n", .{gmlib.version_string});
//! ```

const std = @import("std");

/// A semantic version: `major.minor.patch`, optionally followed by a
/// pre-release suffix such as `"alpha"` (never a build metadata suffix).
pub const Version = struct {
    major: u32,
    minor: u32,
    patch: u32,
    /// Pre-release suffix; `null` for a final release.
    pre_release: ?[]const u8 = null,
};

/// The current library version. Bump this together with `build.zig.zon` and
/// `CHANGELOG.md`.
pub const current: Version = .{
    .major = 0,
    .minor = 4,
    .patch = 0,
    .pre_release = null,
};

/// The current version rendered as `"major.minor.patch"` (or
/// `"major.minor.patch-suffix"` for a pre-release). Comptime constant, so it
/// costs nothing and can be embedded in log messages or `@compileError`.
pub const string: []const u8 = render(current);

fn render(comptime v: Version) []const u8 {
    return if (v.pre_release) |pre|
        std.fmt.comptimePrint("{d}.{d}.{d}-{s}", .{ v.major, v.minor, v.patch, pre })
    else
        std.fmt.comptimePrint("{d}.{d}.{d}", .{ v.major, v.minor, v.patch });
}

test "version string matches the version struct" {
    const testing = std.testing;
    // Keep this in step with `current` (and `build.zig.zon`).
    try testing.expect(std.mem.startsWith(u8, string, "0.4.0"));
    try testing.expectEqual(@as(u32, 0), current.major);
    try testing.expectEqualStrings("1.2.3", render(.{ .major = 1, .minor = 2, .patch = 3 }));
    try testing.expectEqualStrings("1.2.3-rc1", render(.{ .major = 1, .minor = 2, .patch = 3, .pre_release = "rc1" }));
}
