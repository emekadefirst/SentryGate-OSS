//! By convention, root.zig is the root source file when making a package.
const std = @import("std");
const Io = std.Io;

// Re-export the modules that the rest of the gateway and external test files
// pull in via `@import("SentryGate")`. Keeping the surface minimal — only the
// pieces that already compile standalone today; the wider engine/proxy stack
// gets re-exported once Phase 1 wires it up.
pub const types = @import("core/types.core.zig");
pub const loader = @import("utils/loader.utils.zig");
pub const logger = @import("middleware/logger.middlewares.zig");
pub const ratelimit = @import("middleware/rlimit.middlewares.zig");
pub const bodyguard = @import("middleware/bodyguard.middlewares.zig");
pub const ipacl = @import("middleware/ipacl.middlewares.zig");
pub const http = @import("core/http.core.zig");
pub const pool = @import("core/pool.core.zig");
pub const proxy = @import("core/proxy.core.zig");
pub const streaming = @import("core/streaming.core.zig");
pub const status = @import("core/status.core.zig");

/// This is a documentation comment to explain the `printAnotherMessage` function below.
///
/// Accepting an `Io.Writer` instance is a handy way to write reusable code.
pub fn printAnotherMessage(writer: *Io.Writer) Io.Writer.Error!void {
    try writer.print("Run `zig build test` to run the tests.\n", .{});
}

pub fn add(a: i32, b: i32) i32 {
    return a + b;
}

test "basic add functionality" {
    try std.testing.expect(add(3, 7) == 10);
}

// Pull in tests from the modules above so `zig build test` runs them.
test {
    std.testing.refAllDecls(@This());
}
