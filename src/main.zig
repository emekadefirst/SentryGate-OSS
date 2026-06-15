//! SentryGate entry point.
//!
//! Loads the TOML config, validates it, constructs the gateway engine, and
//! enters the accept loop. The process runs until killed (or, on POSIX,
//! receives SIGTERM and the engine drains).

const std = @import("std");
const Io = std.Io;

const loader = @import("utils/loader.utils.zig");
const engine = @import("core/engine.core.zig");

const DEFAULT_CONFIG_PATH = "sentrygate.toml";

pub fn main(init: std.process.Init) !void {
    const arena: std.mem.Allocator = init.arena.allocator();
    const io = init.io;

    // ── 1. Resolve config path ───────────────────────────────────────────
    // First positional argument wins; otherwise fall back to ./sentrygate.toml.
    const args = try init.minimal.args.toSlice(arena);
    const cfg_path: []const u8 = if (args.len > 1) args[1] else DEFAULT_CONFIG_PATH;

    // ── 2. Load + validate the config ────────────────────────────────────
    var cfg = loader.loadFile(io, arena, cfg_path) catch |err| {
        std.debug.print(
            "[sentrygate] failed to load config '{s}': {s}\n",
            .{ cfg_path, @errorName(err) },
        );
        std.process.exit(1);
    };
    defer cfg.deinit();

    if (try loader.validate(&cfg)) |msg| {
        std.debug.print("[sentrygate] config error: {s}\n", .{msg});
        std.process.exit(1);
    }

    // ── 3. Build + run the engine ───────────────────────────────────────
    var gw = engine.Engine.init(io, arena, &cfg) catch |err| {
        std.debug.print(
            "[sentrygate] engine init failed: {s}\n",
            .{@errorName(err)},
        );
        std.process.exit(1);
    };
    defer gw.deinit();

    try gw.run();
}

test "simple test" {
    const gpa = std.testing.allocator;
    var list: std.ArrayList(i32) = .empty;
    defer list.deinit(gpa);
    try list.append(gpa, 42);
    try std.testing.expectEqual(@as(i32, 42), list.pop());
}
