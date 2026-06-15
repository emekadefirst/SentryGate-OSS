//! Signal handling for SentryGate v2 (Phase 4).
//!
//! On POSIX systems:
//!   SIGHUP  (1)  → hot config reload: re-parse sentrygate.toml and atomically
//!                  swap the live config pointer. Existing connections finish on
//!                  the old config; new ones pick up the new config immediately.
//!
//!   SIGTERM (15) → graceful shutdown: set the `shutdown_requested` flag. The
//!                  accept loop checks this flag and drains in-flight requests
//!                  before exiting.
//!
//! On Windows neither signal is available; the flags start as `false` and the
//! gateway runs until the process is killed.

const std = @import("std");
const builtin = @import("builtin");

const is_posix = builtin.os.tag != .windows and builtin.os.tag != .wasi;

/// Global flags checked by the engine's accept loop and hot-reload logic.
/// Written only from signal handlers (or the Windows stub), read from any
/// thread with acquire/release semantics.
pub var shutdown_requested = std.atomic.Value(bool){ .raw = false };
pub var reload_requested = std.atomic.Value(bool){ .raw = false };

/// Install SIGHUP and SIGTERM handlers. No-op on non-POSIX platforms.
///
/// The POSIX implementation lives in a separate private function so its
/// `std.posix.Sigaction` references are never analyzed on Windows builds —
/// Zig only semantically checks functions reachable from the call graph, and
/// `installPosix` is unreachable when `is_posix` is comptime-false.
pub fn install() void {
    if (comptime !is_posix) return;
    installPosix();
}

fn installPosix() void {
    // SIGTERM → graceful shutdown
    var term_action: std.posix.Sigaction = undefined;
    @memset(std.mem.asBytes(&term_action), 0);
    term_action.handler = .{ .handler = @ptrCast(&handleSigterm) };
    std.posix.sigaction(std.posix.SIG.TERM, &term_action, null);

    // SIGHUP → hot reload
    var hup_action: std.posix.Sigaction = undefined;
    @memset(std.mem.asBytes(&hup_action), 0);
    hup_action.handler = .{ .handler = @ptrCast(&handleSighup) };
    std.posix.sigaction(std.posix.SIG.HUP, &hup_action, null);
}

fn handleSigterm(_: c_int) callconv(.c) void {
    shutdown_requested.store(true, .release);
}

fn handleSighup(_: c_int) callconv(.c) void {
    reload_requested.store(true, .release);
}
