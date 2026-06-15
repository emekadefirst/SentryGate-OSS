//! Structured NDJSON request logger for SentryGate v2 (Phase 3).
//!
//! Architecture (DEV.md §4.9 / Logger spec §3-§8):
//!
//!   Request thread
//!     │  builds LogEntry on stack, copies into ring buffer slot
//!     └─ RingBuffer.push()  ← lock-free, never blocks, drops if full
//!
//!   Drain thread (one per process)
//!     │  pops all rings, serialises to NDJSON, writev() to file
//!     └─ sleeps 1 ms when all rings empty
//!
//! The only allocations are at init (ring slots, pre-allocated).
//! log() on the hot path: one atomic store — no mutex, no alloc, no syscall.
//!
//! Targets Zig 0.16's Io-based file API.

const std = @import("std");
const Io = std.Io;
const types = @import("../core/types.core.zig");

pub const RequestStatus = types.RequestStatus;

// ── Ring buffer slot ──────────────────────────────────────────────────────

/// Capacity of each per-thread ring (power of two).
const RING_CAP: usize = 512;

/// A serialised NDJSON line, stored inside the ring so the drain thread only
/// needs to write it — no further allocation or formatting needed.
const RingSlot = struct {
    data: [2048]u8 = undefined,
    len: u16 = 0,
};

/// Single-producer single-consumer lock-free ring buffer.
/// Producer (request thread) calls push(); consumer (drain thread) calls pop().
/// No mutex anywhere. Safe for exactly one producer and one consumer.
fn RingBuffer(comptime T: type, comptime cap: usize) type {
    comptime std.debug.assert(std.math.isPowerOfTwo(cap));
    return struct {
        const Self = @This();
        slots: [cap]T = undefined,
        write_pos: std.atomic.Value(usize) = .{ .raw = 0 },
        read_pos: std.atomic.Value(usize) = .{ .raw = 0 },

        /// Called by the request thread. Returns false if the ring is full
        /// (entry dropped — caller increments a drop counter in Stats).
        pub fn push(self: *Self, entry: T) bool {
            const w = self.write_pos.load(.monotonic);
            const r = self.read_pos.load(.acquire);
            if (w - r >= cap) return false; // full — never block
            self.slots[w & (cap - 1)] = entry;
            self.write_pos.store(w + 1, .release);
            return true;
        }

        /// Called by the drain thread. Returns null if empty.
        pub fn pop(self: *Self) ?T {
            const r = self.read_pos.load(.monotonic);
            const w = self.write_pos.load(.acquire);
            if (r == w) return null;
            const entry = self.slots[r & (cap - 1)];
            self.read_pos.store(r + 1, .release);
            return entry;
        }
    };
}

pub const LogRing = RingBuffer(RingSlot, RING_CAP);

// ── LogEntry ──────────────────────────────────────────────────────────────

/// A single request log record. Slices borrow from the per-request arena and
/// must be serialised before that arena is reset. This is done inside Logger.log
/// before the push, so the ring holds the final NDJSON bytes — not slices.
pub const LogEntry = struct {
    client_ip: []const u8,
    method: []const u8,
    path: []const u8,
    service: []const u8,
    user_agent: []const u8 = "",
    status: RequestStatus,
    http_status: u16,
    latency_us: u64,
    timestamp_s: i64,
    timestamp_ms: u16,
    trace_id: []const u8 = "",
};

// ── Logger ────────────────────────────────────────────────────────────────

pub const LoggerConfig = struct {
    enabled: bool = true,
    /// Output file path. If null, logs go to stdout.
    path: ?[]const u8 = null,
    /// How many ring buffers to allocate (one per worker thread is sufficient;
    /// more rings just waste memory without benefit for SPSC).
    ring_count: usize = 8,
};

pub const Logger = struct {
    cfg: LoggerConfig,
    io: Io,
    rings: []LogRing,
    gpa: std.mem.Allocator,
    file: ?std.Io.File = null,
    write_pos: u64 = 0,
    /// Index of the ring this logger instance pushes to. Set by the engine
    /// based on the thread-local context (round-robined at connection accept).
    ring_idx: std.atomic.Value(usize) = .{ .raw = 0 },

    pub fn init(io: Io, gpa: std.mem.Allocator, cfg: LoggerConfig) !Logger {
        const rings = try gpa.alloc(LogRing, @max(cfg.ring_count, 1));
        for (rings) |*r| r.* = .{};
        return .{ .cfg = cfg, .io = io, .rings = rings, .gpa = gpa };
    }

    /// Open the log file (creating it, preserving existing content). Idempotent.
    pub fn open(self: *Logger) void {
        if (!self.cfg.enabled) return;
        if (self.file != null) return;
        const path = self.cfg.path orelse return; // stdout: no file needed

        if (parentDir(path)) |dir| {
            std.Io.Dir.cwd().createDirPath(self.io, dir) catch {};
        }

        const f = std.Io.Dir.cwd().createFile(self.io, path, .{ .truncate = false }) catch return;
        self.file = f;
        self.write_pos = if (f.stat(self.io)) |st| st.size else |_| 0;
    }

    pub fn deinit(self: *Logger) void {
        // Drain remaining entries before closing.
        self.drainAll();
        if (self.file) |f| f.close(self.io);
        self.file = null;
        self.gpa.free(self.rings);
    }

    /// Push one log entry to the current ring. Lock-free, never blocks.
    /// `ring_hint` allows the caller to steer to a specific ring to minimise
    /// contention (pass the connection's accept index mod ring_count).
    pub fn log(self: *Logger, entry: *const LogEntry, ring_hint: usize) void {
        if (!self.cfg.enabled) return;

        var slot = RingSlot{};
        const line = serialize(entry, &slot.data);
        slot.len = @intCast(line.len);

        const idx = ring_hint % self.rings.len;
        _ = self.rings[idx].push(slot);
        // Dropped entries: currently silent. Phase 8 adds a drop counter to Stats.
    }

    /// Drain all rings and write to the log file (or stdout). Called by the
    /// dedicated drain thread in a tight loop.
    pub fn drainAll(self: *Logger) void {
        for (self.rings) |*ring| {
            while (ring.pop()) |slot| {
                const line = slot.data[0..slot.len];
                if (self.file) |f| {
                    var w_buf: [2048]u8 = undefined;
                    var fw = f.writer(self.io, &w_buf);
                    fw.seekTo(self.write_pos) catch {};
                    fw.interface.writeAll(line) catch {};
                    fw.interface.flush() catch {};
                    self.write_pos += slot.len;
                } else {
                    const stdout = std.Io.File.stdout();
                    stdout.writeStreamingAll(self.io, line) catch {};
                }
            }
        }
    }

    /// Entry point for the background drain thread.
    /// Loops until the process exits. Called via std.Thread.spawn.
    pub fn drainThreadMain(self: *Logger) void {
        const sleep_ns = 1 * std.time.ns_per_ms;
        while (true) {
            self.drainAll();
            // If all rings were empty, sleep briefly to avoid busy-spinning.
            var any = false;
            for (self.rings) |*r| {
                if (r.write_pos.load(.monotonic) != r.read_pos.load(.monotonic)) {
                    any = true;
                    break;
                }
            }
            if (!any) std.Io.sleep(self.io, std.Io.Duration.fromNanoseconds(sleep_ns), .awake) catch {};
        }
    }
};

/// Serialise a LogEntry to NDJSON into `out`. Returns the written slice.
/// Pure function, no allocation, can be called from any thread.
/// All user-controlled string fields are JSON-escaped to prevent log injection.
pub fn serialize(entry: *const LogEntry, out: []u8) []const u8 {
    var w = std.Io.Writer.fixed(out);
    w.writeAll("{\"ts\":") catch {};
    w.print("{d}", .{entry.timestamp_s}) catch {};
    w.writeAll(",\"ts_ms\":") catch {};
    w.print("{d}", .{entry.timestamp_ms}) catch {};
    w.writeAll(",\"client_ip\":\"") catch {};
    escapeJsonStr(&w, entry.client_ip);
    w.writeAll("\",\"method\":\"") catch {};
    escapeJsonStr(&w, entry.method);
    w.writeAll("\",\"path\":\"") catch {};
    escapeJsonStr(&w, entry.path);
    w.writeAll("\",\"service\":\"") catch {};
    escapeJsonStr(&w, entry.service);
    w.writeAll("\",\"status\":\"") catch {};
    w.writeAll(entry.status.label()) catch {};
    w.writeAll("\",\"http_status\":") catch {};
    w.print("{d}", .{entry.http_status}) catch {};
    w.writeAll(",\"latency_us\":") catch {};
    w.print("{d}", .{entry.latency_us}) catch {};
    w.writeAll(",\"agent\":\"") catch {};
    escapeJsonStr(&w, entry.user_agent);
    w.writeAll("\"}\n") catch {};
    return w.buffered();
}

/// Escape a string for safe embedding in a JSON value.
/// Replaces: \ → \\, " → \", control chars → \uXXXX
fn escapeJsonStr(w: *std.Io.Writer, s: []const u8) void {
    for (s) |c| {
        switch (c) {
            '"' => w.writeAll("\\\"") catch {},
            '\\' => w.writeAll("\\\\") catch {},
            '\n' => w.writeAll("\\n") catch {},
            '\r' => w.writeAll("\\r") catch {},
            '\t' => w.writeAll("\\t") catch {},
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                w.print("\\u{x:0>4}", .{c}) catch {};
            },
            else => w.writeByte(c) catch {},
        }
    }
}

fn parentDir(path: []const u8) ?[]const u8 {
    var idx: ?usize = null;
    for (path, 0..) |c, i| {
        if (c == '/' or c == '\\') idx = i;
    }
    const slash = idx orelse return null;
    if (slash == 0) return null;
    return path[0..slash];
}

// ── Tests ─────────────────────────────────────────────────────────────────

const testing = std.testing;

test "ring buffer push/pop ordering" {
    var ring = LogRing{};
    var s1 = RingSlot{};
    s1.data[0] = 'a';
    s1.len = 1;
    var s2 = RingSlot{};
    s2.data[0] = 'b';
    s2.len = 1;

    try testing.expect(ring.push(s1));
    try testing.expect(ring.push(s2));
    const got1 = ring.pop().?;
    try testing.expectEqual('a', got1.data[0]);
    const got2 = ring.pop().?;
    try testing.expectEqual('b', got2.data[0]);
    try testing.expect(ring.pop() == null);
}

test "ring buffer full returns false" {
    var ring = LogRing{};
    // Fill to capacity.
    var i: usize = 0;
    while (i < RING_CAP) : (i += 1) {
        try testing.expect(ring.push(.{}));
    }
    // One more should be dropped.
    try testing.expect(!ring.push(.{}));
    // Drain.
    i = 0;
    while (i < RING_CAP) : (i += 1) {
        try testing.expect(ring.pop() != null);
    }
    try testing.expect(ring.pop() == null);
}

test "serialize produces valid ndjson" {
    const entry = LogEntry{
        .client_ip = "41.58.120.10",
        .method = "POST",
        .path = "/api/v1/trade",
        .service = "api",
        .user_agent = "curl/8.6.0",
        .status = .success,
        .http_status = 200,
        .latency_us = 312,
        .timestamp_s = 1749254400,
        .timestamp_ms = 421,
    };
    var buf: [2048]u8 = undefined;
    const line = serialize(&entry, &buf);
    try testing.expect(std.mem.endsWith(u8, line, "\n"));
    try testing.expect(std.mem.indexOf(u8, line, "\"status\":\"SUCCESS\"") != null);
    try testing.expect(std.mem.indexOf(u8, line, "\"http_status\":200") != null);
    try testing.expect(std.mem.indexOf(u8, line, "\"client_ip\":\"41.58.120.10\"") != null);
}

test "blocked status label" {
    const entry = LogEntry{
        .client_ip = "1.1.1.1",
        .method = "GET",
        .path = "/api/health",
        .service = "api",
        .status = .blocked,
        .http_status = 429,
        .latency_us = 12,
        .timestamp_s = 1749254400,
        .timestamp_ms = 611,
    };
    var buf: [2048]u8 = undefined;
    const line = serialize(&entry, &buf);
    try testing.expect(std.mem.indexOf(u8, line, "\"status\":\"BLOCKED\"") != null);
}

test "parentDir extracts directory" {
    try testing.expectEqualStrings("logs", parentDir("logs/sentrygate.log").?);
    try testing.expectEqualStrings("a/b", parentDir("a/b/c.log").?);
    try testing.expect(parentDir("sentrygate.log") == null);
}
