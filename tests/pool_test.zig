//! Connection pool tests.
//!
//! The pool genuinely closes sockets on eviction / over-bound / deinit, so we
//! can't safely store fake handles. Instead we drive it with real loopback
//! connections: a throwaway listener accepts them and we pool the client ends.
//!
//! The pool's reuse/expiry behaviour is additionally verified end-to-end in
//! tests/phase3_check.sh (upstream_conns stays constant across requests).

const std = @import("std");
const testing = std.testing;
const sentrygate = @import("sentrygate");
const pool_mod = sentrygate.pool;
const net = std.Io.net;

const ConnectionPool = pool_mod.ConnectionPool;

const Harness = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    server: net.Server,
    port: u16,

    fn init(self: *Harness) !void {
        self.threaded = std.Io.Threaded.init(testing.allocator, .{});
        self.io = self.threaded.io();
        var addr = net.IpAddress.parseIp4("127.0.0.1", 0) catch unreachable;
        self.server = try net.IpAddress.listen(&addr, self.io, .{ .reuse_address = true });
        self.port = self.server.socket.address.getPort();
    }

    fn deinit(self: *Harness) void {
        self.server.deinit(self.io);
        self.threaded.deinit();
    }

    /// Make a real connected client stream to the throwaway listener.
    fn dial(self: *Harness) !net.Stream {
        var addr = net.IpAddress.parseIp4("127.0.0.1", self.port) catch unreachable;
        const client = try net.IpAddress.connect(&addr, self.io, .{ .mode = .stream });
        // Accept and immediately drop the server side; we only need the client fd.
        const accepted = try self.server.accept(self.io);
        accepted.close(self.io);
        return client;
    }
};

test "checkout returns null when empty" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();

    var pool = ConnectionPool.init(h.io, testing.allocator, .{});
    defer pool.deinit();

    try testing.expect(pool.checkout("127.0.0.1:1", 0) == null);
}

test "checkin then checkout reuses connection" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();

    var pool = ConnectionPool.init(h.io, testing.allocator, .{});
    defer pool.deinit();

    pool.checkin("k", try h.dial(), 1000);
    try testing.expectEqual(@as(usize, 1), pool.idleCount());

    const got = pool.checkout("k", 1000);
    try testing.expect(got != null);
    try testing.expectEqual(@as(usize, 0), pool.idleCount());
    got.?.close(h.io);
}

test "expired connections are skipped and dropped on checkout" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();

    var pool = ConnectionPool.init(h.io, testing.allocator, .{ .max_idle_ms = 1000 });
    defer pool.deinit();

    pool.checkin("k", try h.dial(), 0); // idle since t=0
    try testing.expect(pool.checkout("k", 2000) == null); // expired at t=2000
    try testing.expectEqual(@as(usize, 0), pool.idleCount());
}

test "per-host idle bound is respected" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();

    var pool = ConnectionPool.init(h.io, testing.allocator, .{ .max_idle_per_host = 2 });
    defer pool.deinit();

    pool.checkin("k", try h.dial(), 0);
    pool.checkin("k", try h.dial(), 0);
    pool.checkin("k", try h.dial(), 0); // exceeds bound -> closed, not stored

    try testing.expectEqual(@as(usize, 2), pool.idleCount());
}
