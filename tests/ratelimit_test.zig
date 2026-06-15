//! Rate limiter tests — ports the behaviour cases from DEV.md's spec.

const std = @import("std");
const testing = std.testing;
const sentrygate = @import("sentrygate");
const ratelimit = sentrygate.ratelimit;

const RateLimiter = ratelimit.RateLimiter;

/// Spin up a Threaded Io for tests. Caller must call `t.deinit()`.
fn testIo(t: *std.Io.Threaded) std.Io {
    t.* = std.Io.Threaded.init(testing.allocator, .{});
    return t.io();
}

test "new IP first request allowed" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 60 });
    defer limiter.deinit();

    try testing.expect(!limiter.isSpamming("41.58.1.1", 60, null));
}

test "IP blocked after capacity requests in same second" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 5 });
    defer limiter.deinit();

    // 5 requests — all allowed (first grants 4 tokens, consumes down to 0).
    var i: usize = 0;
    while (i < 5) : (i += 1) {
        try testing.expect(!limiter.isSpamming("10.0.0.1", 5, null));
    }
    // 6th — blocked.
    try testing.expect(limiter.isSpamming("10.0.0.1", 5, null));
}

test "per-service keys are independent" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 2 });
    defer limiter.deinit();

    _ = limiter.isSpamming("10.0.0.1", 2, "api");
    _ = limiter.isSpamming("10.0.0.1", 2, "api");
    try testing.expect(limiter.isSpamming("10.0.0.1", 2, "api")); // blocked on api

    // auth bucket is independent.
    try testing.expect(!limiter.isSpamming("10.0.0.1", 2, "auth"));
}

test "tracked keys count grows with unique IPs" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 60 });
    defer limiter.deinit();

    _ = limiter.isSpamming("1.1.1.1", 60, null);
    _ = limiter.isSpamming("2.2.2.2", 60, null);
    _ = limiter.isSpamming("1.1.1.1", 60, null); // same key again

    try testing.expectEqual(@as(usize, 2), limiter.trackedKeys());
}

test "max_keys bound is respected via eviction" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 60, .max_keys = 4 });
    defer limiter.deinit();

    var i: usize = 0;
    while (i < 10) : (i += 1) {
        var ip_buf: [16]u8 = undefined;
        const ip = std.fmt.bufPrint(&ip_buf, "10.0.0.{d}", .{i}) catch unreachable;
        _ = limiter.isSpamming(ip, 60, null);
    }
    // Never exceeds the cap.
    try testing.expect(limiter.trackedKeys() <= 4);
}

test "eviction sweep removes fully-refilled buckets" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 60 });
    defer limiter.deinit();

    _ = limiter.isSpamming("192.168.1.1", 60, null);
    try testing.expectEqual(@as(usize, 1), limiter.trackedKeys());

    // Back-date the bucket > 60s so its projected tokens reach capacity and it
    // qualifies for eviction (mirrors v1's "fully refilled" cleanup).
    _ = limiter.backdateForTest("192.168.1.1", null, 61_000);
    limiter.runEvictionSweep();
    try testing.expectEqual(@as(usize, 0), limiter.trackedKeys());
}

test "retryAfter is positive when blocked" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 1 });
    defer limiter.deinit();

    // capacity 1: first request consumes the only token (starts at 0 tokens).
    try testing.expect(!limiter.isSpamming("5.5.5.5", 1, null));
    // second is blocked.
    try testing.expect(limiter.isSpamming("5.5.5.5", 1, null));
    try testing.expect(limiter.retryAfterSeconds("5.5.5.5", null) >= 1);
}

test "concurrent access: many threads hammer shared IPs without crashing" {
    var t: std.Io.Threaded = undefined;
    const io = testIo(&t);
    defer t.deinit();

    var limiter = RateLimiter.init(io, testing.allocator, .{ .default_capacity = 60 });
    defer limiter.deinit();

    const N_THREADS = 8;
    const N_REQUESTS = 5_000;

    const Worker = struct {
        fn run(lim: *RateLimiter, id: usize) void {
            var i: usize = 0;
            while (i < N_REQUESTS) : (i += 1) {
                var ip_buf: [16]u8 = undefined;
                // All threads contend on the same 10 IPs -> maximum contention
                // on the lock-free consume path plus first-seen insert races.
                const ip = std.fmt.bufPrint(&ip_buf, "10.0.0.{d}", .{(id + i) % 10}) catch unreachable;
                _ = lim.isSpamming(ip, 60, null);
            }
        }
    };

    var threads: [N_THREADS]std.Thread = undefined;
    for (&threads, 0..) |*th, tid| {
        th.* = try std.Thread.spawn(.{}, Worker.run, .{ &limiter, tid });
    }
    for (&threads) |th| th.join();

    // Exactly the 10 contended IPs should be tracked — no duplicates from
    // insert races, no corruption.
    try testing.expectEqual(@as(usize, 10), limiter.trackedKeys());
}
