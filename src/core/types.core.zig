
const std = @import("std");

pub const Clock = struct {
    // --- wall-clock (real) ---

    /// Milliseconds since Unix epoch. Use for log entry timestamps.
    pub fn nowMs(io: std.Io) i64 {
        const ts = std.Io.Clock.now(.real, io);
        // Timestamp.nanoseconds is the raw i128 ns-since-epoch value.
        return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_ms));
    }

    /// Microseconds since Unix epoch.
    pub fn nowUs(io: std.Io) i64 {
        const ts = std.Io.Clock.now(.real, io);
        return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_us));
    }

    /// Seconds since Unix epoch. Use for JWT `iat`/`exp`, rate-limit windows.
    pub fn nowS(io: std.Io) i64 {
        const ts = std.Io.Clock.now(.real, io);
        return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_s));
    }

    // --- monotonic (awake) ---

    /// Capture a monotonic instant. Store the returned Timestamp and pass to
    /// `elapsedMs` later to measure elapsed time without wall-clock skew.
    pub fn instant(io: std.Io) std.Io.Timestamp {
        return std.Io.Clock.now(.awake, io);
    }

    /// Milliseconds elapsed between `start` (from `instant()`) and now.
    pub fn elapsedMs(start: std.Io.Timestamp, io: std.Io) i64 {
        const end = std.Io.Clock.now(.awake, io);
        return start.durationTo(end).toMilliseconds();
    }

    /// Microseconds elapsed — use for sub-ms latency tracking.
    pub fn elapsedUs(start: std.Io.Timestamp, io: std.Io) i64 {
        const end = std.Io.Clock.now(.awake, io);
        return start.durationTo(end).toNanoseconds() / std.time.ns_per_us;
    }
};

// ---------------------------------------------------------------------------
// RequestStatus
// ---------------------------------------------------------------------------

pub const RequestStatus = enum(u8) {
    /// Forwarded upstream; upstream returned 2xx or 3xx.
    success = 0,
    /// Upstream returned 4xx/5xx, connection failed, or timed out.
    failed = 1,
    /// Rejected by SentryGate before reaching upstream (rate limit, auth,
    /// body-size cap, circuit open, IP block).
    blocked = 2,
    /// Long-lived connection accepted (WebSocket / SSE) — no terminal
    /// response yet.
    forwarded = 3,

    pub fn label(self: RequestStatus) []const u8 {
        return switch (self) {
            .success => "SUCCESS",
            .failed => "FAILED",
            .blocked => "BLOCKED",
            .forwarded => "FORWARDED",
        };
    }
};

// ---------------------------------------------------------------------------
// Rate-limit mode
// ---------------------------------------------------------------------------


pub const RateLimitMode = enum {
    /// Rate limiting disabled entirely.
    disabled,
    /// Use the global defaults from ServiceConfig (rate_limit / rate_window_s).
    default,
    /// Per-service overrides are in effect; ignores global defaults.
    custom,
};

// ---------------------------------------------------------------------------
// ServiceConfig
// ---------------------------------------------------------------------------

pub const ServiceConfig = struct {
    /// Service name (the key in `[services.<name>]`). Arena-owned.
    name: []const u8,

    /// Upstream target URL, e.g. "http://localhost:8000".
    target: []const u8,

    /// Strip the matched route prefix before forwarding upstream.
    strip_prefix: bool = false,

    /// Require SentryAuth (JWT / API key) for this service.
    auth_required: bool = false,

    /// Upstream request timeout in milliseconds.
    timeout_ms: u32 = 5_000,

    /// Token bucket capacity — maximum requests allowed per rate_window_ms.
    rate_limit: u32 = 60,

    /// Rate limit window in milliseconds.
    /// Named _ms (not _s) for consistency with timeout_ms.
    /// Default: 60 000 ms (60 s).
    rate_window_ms: u32 = 60_000,

    /// Maximum request body in bytes. 0 = unlimited (not recommended).
    /// Single field; use bytes to avoid any kB/MB ambiguity at the
    /// enforcement site.  Default: 10 MiB.
    max_body_bytes: u64 = 10 * 1024 * 1024,

    /// Gzip-compress upstream responses before forwarding to the client.
    compress_payload: bool = true,

    /// Accept and proxy WebSocket upgrade requests for this service.
    ws_enabled: bool = false,

    /// Accept and proxy Server-Sent Events streams for this service.
    sse_enabled: bool = false,
};

// ---------------------------------------------------------------------------
// TargetUrl
// ---------------------------------------------------------------------------

/// Parsed view of a service target URL.
/// All slices borrow from the original `raw` string — no copies made.
pub const TargetUrl = struct {
    /// One of "http", "https", "ws", "wss".
    scheme: []const u8,
    host: []const u8,
    port: u16,
    /// Path component of the target URL, e.g. "" or "/" or "/v1".
    path: []const u8,
    /// True when the scheme implies TLS ("https" or "wss").
    tls: bool,

    /// Parse a target such as:
    ///   "http://localhost:8000"
    ///   "https://api.example.com/v1"
    ///   "ws://localhost:9000"
    ///   "wss://api.example.com/ws"
    ///
    /// Returned slices borrow from `raw` — caller must keep `raw` alive.
    pub fn parse(raw: []const u8) !TargetUrl {
        var rest = raw;
        var tls = false;
        var scheme: []const u8 = undefined;

        // Match the longest prefix first to avoid "ws" matching "wss://".
        if (std.mem.startsWith(u8, rest, "https://")) {
            tls = true;
            scheme = "https";
            rest = rest["https://".len..];
        } else if (std.mem.startsWith(u8, rest, "wss://")) {
            tls = true;
            scheme = "wss";
            rest = rest["wss://".len..];
        } else if (std.mem.startsWith(u8, rest, "http://")) {
            tls = false;
            scheme = "http";
            rest = rest["http://".len..];
        } else if (std.mem.startsWith(u8, rest, "ws://")) {
            tls = false;
            scheme = "ws";
            rest = rest["ws://".len..];
        } else {
            return error.UnsupportedScheme;
        }

        if (rest.len == 0) return error.MissingHost;

        // Split authority (host[:port]) from path.
        var authority = rest;
        var path: []const u8 = "";
        if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
            authority = rest[0..slash];
            path = rest[slash..];
        }

        if (authority.len == 0) return error.MissingHost;

        var host = authority;
        var port: u16 = if (tls) 443 else 80;

        // Extract optional port from the authority.
        if (std.mem.lastIndexOfScalar(u8, authority, ':')) |colon| {
            host = authority[0..colon];
            const port_str = authority[colon + 1 ..];
            if (port_str.len == 0) return error.InvalidPort;
            port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidPort;
        }

        if (host.len == 0) return error.MissingHost;

        return .{
            .scheme = scheme,
            .host = host,
            .port = port,
            .path = path,
            .tls = tls,
        };
    }

    /// Returns true when this target uses a WebSocket scheme.
    pub fn isWebSocket(self: TargetUrl) bool {
        return std.mem.eql(u8, self.scheme, "ws") or
            std.mem.eql(u8, self.scheme, "wss");
    }
};

// ---------------------------------------------------------------------------
// Config sections
// ---------------------------------------------------------------------------

/// `[base]` section.
pub const BaseConfig = struct {
    logging: bool = true,
    rate_limit_mode: RateLimitMode = .default,
};

/// `[server]` section.
pub const ServerConfig = struct {
    port: u16 = 80,
    name: []const u8 = "SentryGate",
    ssl_enabled: bool = false,
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    /// 0 = auto-detect CPU count at runtime.
    workers: u32 = 0,
    http2: bool = false,
    backlog: u31 = 65_535,
    /// Newline-separated CIDR list of trusted reverse proxies that may set
    /// X-Forwarded-For. Empty = trust no proxy; use TCP peer address only.
    trusted_proxies: []const u8 = "",
    /// When TLS is active, bind a plaintext listener on this port and issue
    /// 301 redirects to the HTTPS origin. 0 = disabled.
    http_redirect_port: u16 = 0,
};

/// `[auth]` section — SentryAuth JWT settings.
pub const AuthConfig = struct {
    /// Shared secret for HS256 JWT verification.
    /// Empty → auth cannot succeed; any auth_required service rejects all requests.
    secret: []const u8 = "",
};

/// `[admin]` section — internal admin API access control.
pub const AdminConfig = struct {
    /// Bearer token for all /sentry-admin/* routes.
    /// Must be ≥ 32 characters. Empty → admin API disabled entirely.
    token: []const u8 = "",
    /// Newline-separated CIDR allowlist for admin endpoints.
    /// Empty → any IP may attempt (only the bearer token protects it).
    allowed_cidrs: []const u8 = "",
};

/// `[monitoring]` section — observability endpoint access control.
pub const MonitoringConfig = struct {
    /// Newline-separated CIDRs permitted to reach /sentry-status and
    /// /sentry-metrics. Empty → deny all (recommended for internet-facing
    /// deployments).
    allowed_cidrs: []const u8 = "",
};

/// `[logging]` section.
pub const LoggingConfig = struct {
    /// Log file path. Empty → write to stdout.
    path: []const u8 = "SentryGate/sentrygate.log",
};

// ---------------------------------------------------------------------------
// GatewayConfig — root config object
// ---------------------------------------------------------------------------

/// Fully parsed gateway configuration.
///
/// All []const u8 fields (including nested structs and StringHashMap keys)
/// are owned by `arena`. Call `deinit()` to free everything at once.
pub const GatewayConfig = struct {
    base: BaseConfig = .{},
    server: ServerConfig = .{},
    auth: AuthConfig = .{},
    admin: AdminConfig = .{},
    monitoring: MonitoringConfig = .{},
    logging: LoggingConfig = .{},

    /// service name → ServiceConfig. Both keys and values are arena-owned.
    services: std.StringHashMapUnmanaged(ServiceConfig) = .{},

    /// Backing arena for all owned memory in this config.
    /// Must be last so that deinit order is deterministic.
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *GatewayConfig) void {
        // The hash map's internal arrays are allocated through the arena
        // allocator, so freeing the arena releases them too.
        self.arena.deinit();
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "TargetUrl.parse — http with explicit port" {
    const u = try TargetUrl.parse("http://localhost:8000");
    try std.testing.expectEqualStrings("http", u.scheme);
    try std.testing.expectEqualStrings("localhost", u.host);
    try std.testing.expectEqual(@as(u16, 8000), u.port);
    try std.testing.expectEqual(false, u.tls);
    try std.testing.expectEqualStrings("", u.path);
    try std.testing.expect(!u.isWebSocket());
}

test "TargetUrl.parse — https default port and path" {
    const u = try TargetUrl.parse("https://api.example.com/v1/data");
    try std.testing.expectEqualStrings("https", u.scheme);
    try std.testing.expectEqualStrings("api.example.com", u.host);
    try std.testing.expectEqual(@as(u16, 443), u.port);
    try std.testing.expectEqual(true, u.tls);
    try std.testing.expectEqualStrings("/v1/data", u.path);
    try std.testing.expect(!u.isWebSocket());
}

test "TargetUrl.parse — http default port 80" {
    const u = try TargetUrl.parse("http://example.com");
    try std.testing.expectEqual(@as(u16, 80), u.port);
}

test "TargetUrl.parse — ws scheme" {
    const u = try TargetUrl.parse("ws://localhost:9000/socket");
    try std.testing.expectEqualStrings("ws", u.scheme);
    try std.testing.expectEqual(@as(u16, 9000), u.port);
    try std.testing.expectEqual(false, u.tls);
    try std.testing.expectEqualStrings("/socket", u.path);
    try std.testing.expect(u.isWebSocket());
}

test "TargetUrl.parse — wss scheme default port" {
    const u = try TargetUrl.parse("wss://realtime.example.com");
    try std.testing.expectEqualStrings("wss", u.scheme);
    try std.testing.expectEqual(@as(u16, 443), u.port);
    try std.testing.expectEqual(true, u.tls);
    try std.testing.expect(u.isWebSocket());
}

test "TargetUrl.parse — rejects unknown scheme" {
    try std.testing.expectError(error.UnsupportedScheme, TargetUrl.parse("ftp://x"));
}

test "TargetUrl.parse — rejects empty host" {
    try std.testing.expectError(error.MissingHost, TargetUrl.parse("http://"));
}

test "TargetUrl.parse — rejects invalid port" {
    try std.testing.expectError(error.InvalidPort, TargetUrl.parse("http://localhost:notaport"));
}

test "RequestStatus.label" {
    try std.testing.expectEqualStrings("SUCCESS", RequestStatus.success.label());
    try std.testing.expectEqualStrings("BLOCKED", RequestStatus.blocked.label());
}