//! Admin / observability for SentryGate v2 (Phase 2 + 4).
//!
//! Phase 2: `/sentry-status` JSON endpoint.
//! Phase 4: `/sentry-metrics` Prometheus-compatible text format endpoint.

const std = @import("std");
const types = @import("types.core.zig");
const Clock = types.Clock;

pub const Stats = struct {
    requests_total: std.atomic.Value(u64) = .{ .raw = 0 },
    requests_success: std.atomic.Value(u64) = .{ .raw = 0 },
    requests_failed: std.atomic.Value(u64) = .{ .raw = 0 },
    requests_blocked: std.atomic.Value(u64) = .{ .raw = 0 },
    active_connections: std.atomic.Value(i64) = .{ .raw = 0 },
    /// WebSocket / SSE connections currently open (Phase 5).
    active_streams: std.atomic.Value(i64) = .{ .raw = 0 },
    /// Process start time (unix seconds), set at init.
    start_time_s: i64 = 0,

    pub fn init(io: std.Io) Stats {
        return .{ .start_time_s = Clock.nowS(io) };
    }

    pub fn incTotal(self: *Stats) void {
        _ = self.requests_total.fetchAdd(1, .monotonic);
    }
    pub fn incSuccess(self: *Stats) void {
        _ = self.requests_success.fetchAdd(1, .monotonic);
    }
    pub fn incFailed(self: *Stats) void {
        _ = self.requests_failed.fetchAdd(1, .monotonic);
    }
    pub fn incBlocked(self: *Stats) void {
        _ = self.requests_blocked.fetchAdd(1, .monotonic);
    }
    pub fn connOpened(self: *Stats) void {
        _ = self.active_connections.fetchAdd(1, .monotonic);
    }
    pub fn connClosed(self: *Stats) void {
        _ = self.active_connections.fetchSub(1, .monotonic);
    }
    pub fn streamOpened(self: *Stats) void {
        _ = self.active_streams.fetchAdd(1, .monotonic);
    }
    pub fn streamClosed(self: *Stats) void {
        _ = self.active_streams.fetchSub(1, .monotonic);
    }

    /// Serialize the status JSON into `out`. Returns the written slice.
    /// `now_s` is the current unix time (caller supplies via the Io clock).
    pub fn render(self: *const Stats, name: []const u8, now_s: i64, out: []u8) []const u8 {
        const uptime: i64 = now_s - self.start_time_s;
        var w = std.Io.Writer.fixed(out);
        w.print(
            "{{\"status\":\"ok\",\"name\":\"{s}\",\"uptime_s\":{d}," ++
                "\"requests_total\":{d},\"requests_success\":{d}," ++
                "\"requests_failed\":{d},\"requests_blocked\":{d}," ++
                "\"active_connections\":{d},\"active_streams\":{d}}}",
            .{
                name,
                uptime,
                self.requests_total.load(.monotonic),
                self.requests_success.load(.monotonic),
                self.requests_failed.load(.monotonic),
                self.requests_blocked.load(.monotonic),
                self.active_connections.load(.monotonic),
                self.active_streams.load(.monotonic),
            },
        ) catch {};
        return w.buffered();
    }

    /// Serialize Prometheus-compatible text metrics into `out`.
    /// Format: one metric per line in OpenMetrics / Prometheus text exposition.
    pub fn renderPrometheus(self: *const Stats, name: []const u8, now_s: i64, out: []u8) []const u8 {
        const uptime: i64 = now_s - self.start_time_s;
        var w = std.Io.Writer.fixed(out);
        w.print(
            "# HELP sentrygate_requests_total Total requests processed\n" ++
                "# TYPE sentrygate_requests_total counter\n" ++
                "sentrygate_requests_total{{gateway=\"{s}\"}} {d}\n" ++
                "# HELP sentrygate_requests_success Successful requests (2xx/3xx)\n" ++
                "# TYPE sentrygate_requests_success counter\n" ++
                "sentrygate_requests_success{{gateway=\"{s}\"}} {d}\n" ++
                "# HELP sentrygate_requests_failed Failed requests (4xx/5xx/upstream error)\n" ++
                "# TYPE sentrygate_requests_failed counter\n" ++
                "sentrygate_requests_failed{{gateway=\"{s}\"}} {d}\n" ++
                "# HELP sentrygate_requests_blocked Blocked requests (rate limit/auth/geo)\n" ++
                "# TYPE sentrygate_requests_blocked counter\n" ++
                "sentrygate_requests_blocked{{gateway=\"{s}\"}} {d}\n" ++
                "# HELP sentrygate_active_connections Current open client connections\n" ++
                "# TYPE sentrygate_active_connections gauge\n" ++
                "sentrygate_active_connections{{gateway=\"{s}\"}} {d}\n" ++
                "# HELP sentrygate_active_streams Current open WebSocket/SSE streams\n" ++
                "# TYPE sentrygate_active_streams gauge\n" ++
                "sentrygate_active_streams{{gateway=\"{s}\"}} {d}\n" ++
                "# HELP sentrygate_uptime_seconds Gateway uptime in seconds\n" ++
                "# TYPE sentrygate_uptime_seconds gauge\n" ++
                "sentrygate_uptime_seconds{{gateway=\"{s}\"}} {d}\n",
            .{
                name, self.requests_total.load(.monotonic),
                name, self.requests_success.load(.monotonic),
                name, self.requests_failed.load(.monotonic),
                name, self.requests_blocked.load(.monotonic),
                name, self.active_connections.load(.monotonic),
                name, self.active_streams.load(.monotonic),
                name, uptime,
            },
        ) catch {};
        return w.buffered();
    }
};

/// True if this request path targets the JSON status endpoint.
pub fn isStatusPath(path: []const u8) bool {
    const base = "/sentry-status";
    if (!std.mem.startsWith(u8, path, base)) return false;
    if (path.len == base.len) return true;
    return path[base.len] == '/' or path[base.len] == '?';
}

/// True if this request path targets the Prometheus metrics endpoint.
pub fn isMetricsPath(path: []const u8) bool {
    const base = "/sentry-metrics";
    if (!std.mem.startsWith(u8, path, base)) return false;
    if (path.len == base.len) return true;
    return path[base.len] == '/' or path[base.len] == '?';
}

const testing = std.testing;

test "isStatusPath matches" {
    try testing.expect(isStatusPath("/sentry-status"));
    try testing.expect(isStatusPath("/sentry-status/"));
    try testing.expect(isStatusPath("/sentry-status?x=1"));
    try testing.expect(!isStatusPath("/sentry-statusx"));
    try testing.expect(!isStatusPath("/api/sentry-status"));
}

test "isMetricsPath matches" {
    try testing.expect(isMetricsPath("/sentry-metrics"));
    try testing.expect(isMetricsPath("/sentry-metrics/"));
    try testing.expect(!isMetricsPath("/sentry-metricsx"));
}

test "render produces ok json" {
    var stats = Stats{ .start_time_s = 1000 };
    stats.incTotal();
    stats.incSuccess();

    var buf: [1024]u8 = undefined;
    const json = stats.render("Test", 1010, &buf);
    try testing.expect(std.mem.indexOf(u8, json, "\"status\":\"ok\"") != null);
    try testing.expect(std.mem.indexOf(u8, json, "\"requests_total\":1") != null);
    try testing.expect(std.mem.indexOf(u8, json, "\"name\":\"Test\"") != null);
    try testing.expect(std.mem.indexOf(u8, json, "\"uptime_s\":10") != null);
    try testing.expect(std.mem.indexOf(u8, json, "\"active_streams\":0") != null);
}

test "renderPrometheus produces valid format" {
    var stats = Stats{ .start_time_s = 0 };
    stats.incTotal();

    var buf: [4096]u8 = undefined;
    const prom = stats.renderPrometheus("sg", 10, &buf);
    try testing.expect(std.mem.indexOf(u8, prom, "sentrygate_requests_total") != null);
    try testing.expect(std.mem.indexOf(u8, prom, "sentrygate_uptime_seconds") != null);
    try testing.expect(std.mem.indexOf(u8, prom, "sentrygate_active_streams") != null);
    // All lines end with \n (Prometheus text format requirement)
    try testing.expect(prom[prom.len - 1] == '\n');
}
