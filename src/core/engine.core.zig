//! The gateway engine: accept loop wiring the full middleware pipeline.
//!
//! Per-request pipeline:
//!   1. /sentry-status (JSON) and /sentry-metrics (Prometheus) short-circuits
//!   2. Route match (404 if none)
//!   3. Rate limit (429 BLOCKED if exceeded)
//!   4. Auth (401 BLOCKED if required and invalid)
//!   5. Protocol detection → WebSocket tunnel / SSE stream / regular proxy
//!   6. Log the outcome (NDJSON via lock-free ring buffer)
//!
//! Phase 3: client keepalive, upstream connection pooling, lock-free logger.
//! Phase 4: SIGHUP/SIGTERM, Prometheus /sentry-metrics, graceful drain.
//! Phase 5: WebSocket upgrade tunnel, SSE streaming, gRPC detection.
//!
//! Targets Zig 0.16's Io-based networking.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const types = @import("types.core.zig");
const http = @import("http.core.zig");
const proxy = @import("proxy.core.zig");
const pool_mod = @import("pool.core.zig");
const status_mod = @import("status.core.zig");
const ratelimit = @import("../middleware/rlimit.middlewares.zig");
const logger_mod = @import("../middleware/logger.middlewares.zig");
const bodyguard = @import("../middleware/bodyguard.middlewares.zig");
const signals = @import("signals.core.zig");
const streaming = @import("streaming.core.zig");
const ipacl = @import("../middleware/ipacl.middlewares.zig");
const tlsopt = @import("tlsopt.core.zig");
/// The TLS implementation (real OpenSSL-backed when `-Dtls=true`, else a stub).
const tls = tlsopt.impl;

const GatewayConfig = types.GatewayConfig;
const RequestStatus = types.RequestStatus;
const Clock = types.Clock;

/// Max bytes for a single request head + body (no streaming uploads yet).
const MAX_REQUEST_BYTES = 1 << 20; // 1 MB
/// Initial per-request buffer. Covers typical headers + small bodies; grows on
/// demand up to MAX_REQUEST_BYTES. Avoids a 1 MB alloc+zero on every request.
const INITIAL_REQUEST_BYTES = 16 * 1024; // 16 KB
/// Max requests served on one keepalive connection before forcing a close.
const MAX_KEEPALIVE_REQUESTS = 1000;
/// Max concurrent in-flight connections handled via io.async.
const MAX_CONCURRENT = 1024;

pub const Engine = struct {
    cfg: *const GatewayConfig,
    gpa: std.mem.Allocator,
    io: Io,
    limiter: *ratelimit.RateLimiter,
    logger: *logger_mod.Logger,
    stats: *status_mod.Stats,
    pool: *pool_mod.ConnectionPool,
    /// Parsed trusted proxy CIDRs for X-Forwarded-For trust model.
    trusted_proxy_cidrs: []const ipacl.Ipv4Cidr = &.{},
    /// Parsed admin allowed CIDRs.
    admin_cidrs: []const ipacl.Ipv4Cidr = &.{},
    /// Parsed monitoring allowed CIDRs.
    monitoring_cidrs: []const ipacl.Ipv4Cidr = &.{},
    /// Optional TLS context. When set, accepted connections are TLS-terminated.
    ssl: ?tls.SslContext = null,

    /// Construct an Engine, allocating its long-lived sub-systems (stats,
    /// connection pool, rate limiter, NDJSON logger) on `gpa`. The returned
    /// Engine borrows `cfg` — caller must keep it alive until `deinit`.
    ///
    /// Phase 1 OSS: trusted-proxy / admin / monitoring CIDR lists are left
    /// empty (the engine treats them as "trust no proxy" / "allow monitoring
    /// from anywhere"). TLS context is constructed only when both
    /// `-Dtls=true` and `[server] ssl_enabled` are set.
    pub fn init(io: Io, gpa: std.mem.Allocator, cfg: *const GatewayConfig) !Engine {
        var ssl = try maybeInitTls(cfg);
        errdefer if (ssl) |*s| s.deinit();

        const stats = try gpa.create(status_mod.Stats);
        errdefer gpa.destroy(stats);
        stats.* = status_mod.Stats.init(io);

        const conn_pool = try gpa.create(pool_mod.ConnectionPool);
        errdefer gpa.destroy(conn_pool);
        conn_pool.* = pool_mod.ConnectionPool.init(io, gpa, .{});
        errdefer conn_pool.deinit();

        const limiter = try gpa.create(ratelimit.RateLimiter);
        errdefer gpa.destroy(limiter);
        limiter.* = ratelimit.RateLimiter.init(io, gpa, .{});
        errdefer limiter.deinit();

        const logger = try gpa.create(logger_mod.Logger);
        errdefer gpa.destroy(logger);
        logger.* = try logger_mod.Logger.init(io, gpa, .{
            .enabled = cfg.base.logging,
            .path = if (cfg.logging.path.len == 0) null else cfg.logging.path,
            .ring_count = 1,
        });
        errdefer logger.deinit();
        logger.open();

        return .{
            .cfg = cfg,
            .gpa = gpa,
            .io = io,
            .limiter = limiter,
            .logger = logger,
            .stats = stats,
            .pool = conn_pool,
            .ssl = ssl,
        };
    }

    /// Tear down everything `init` created. Safe to call only once.
    pub fn deinit(self: *Engine) void {
        self.logger.deinit();
        self.gpa.destroy(self.logger);
        self.limiter.deinit();
        self.gpa.destroy(self.limiter);
        self.pool.deinit();
        self.gpa.destroy(self.pool);
        self.gpa.destroy(self.stats);
        if (self.ssl) |*ctx| ctx.deinit();
    }

    pub fn run(self: *Engine) !void {
        var addr = net.IpAddress.parseIp4("0.0.0.0", self.cfg.server.port) catch
            return error.InvalidBindAddress;

        var server = net.IpAddress.listen(&addr, self.io, .{
            .reuse_address = true,
            .kernel_backlog = self.cfg.server.backlog,
        }) catch |err| {
            std.debug.print(
                "[sentrygate] failed to bind 0.0.0.0:{d}: {s}\n",
                .{ self.cfg.server.port, @errorName(err) },
            );
            return err;
        };
        defer server.deinit(self.io);

        std.debug.print(
            "[sentrygate] {s} listening on 0.0.0.0:{d}\n",
            .{ self.cfg.server.name, self.cfg.server.port },
        );

        // Ring of in-flight connection futures so slow connections don't block
        // new ones. When the ring is full we await the oldest before accepting.
        const Fut = Io.Future(void);
        var futures: [MAX_CONCURRENT]?Fut = @splat(null);
        var idx: usize = 0;

        while (true) {
            // Phase 4: check graceful-shutdown flag (set by SIGTERM handler).
            if (signals.shutdown_requested.load(.acquire)) {
                std.debug.print("[sentrygate] SIGTERM received, draining connections...\n", .{});
                for (&futures) |*mf| {
                    if (mf.*) |*f| {
                        f.await(self.io);
                        mf.* = null;
                    }
                }
                std.debug.print("[sentrygate] drain complete, shutting down.\n", .{});
                return;
            }

            // Phase 4: check hot-reload flag (set by SIGHUP handler).
            if (signals.reload_requested.load(.acquire)) {
                signals.reload_requested.store(false, .release);
                std.debug.print("[sentrygate] SIGHUP received — hot reload noted " ++
                    "(atomic config pointer swap lands in a future iteration).\n", .{});
            }

            const stream = server.accept(self.io) catch |err| {
                std.debug.print("[sentrygate] accept error: {s}\n", .{@errorName(err)});
                continue;
            };

            if (futures[idx]) |*f| f.await(self.io);

            futures[idx] = self.io.async(handleConnectionEntry, .{ self, stream, idx });
            idx = (idx + 1) % MAX_CONCURRENT;
        }
    }

    fn handleConnectionEntry(self: *Engine, stream: net.Stream, ring_hint: usize) void {
        self.stats.connOpened();
        defer self.stats.connClosed();

        // Capture the peer (client) IP from the accepted socket. Both the POSIX
        // and Windows accept paths populate `socket.address` with the remote
        // peer address, so no extra getpeername syscall is needed. We copy the
        // formatted IP into a stack buffer that lives for the whole connection.
        var peer_buf: [64]u8 = undefined;
        const peer_ip = peerIpStr(stream.socket.address, &peer_buf);

        if (self.ssl) |*ctx| {
            self.handleTlsConnection(ctx, stream, peer_ip, ring_hint);
        } else {
            self.handleConnection(stream, peer_ip, ring_hint);
        }
    }

    /// Plain (non-TLS) connection: build socket reader/writer and serve.
    fn handleConnection(self: *Engine, stream: net.Stream, peer_ip: []const u8, ring_hint: usize) void {
        defer stream.close(self.io);

        var r_buf: [16 * 1024]u8 = undefined;
        var sr = stream.reader(self.io, &r_buf);
        const r = &sr.interface;

        var w_buf: [16 * 1024]u8 = undefined;
        var sw = stream.writer(self.io, &w_buf);
        const w = &sw.interface;

        self.serveLoop(r, w, peer_ip, false, ring_hint);
    }

    /// TLS connection: perform the handshake, then serve over the SSL stream.
    /// Only reachable when the binary was built with `-Dtls=true`.
    fn handleTlsConnection(self: *Engine, ctx: *tls.SslContext, stream: net.Stream, peer_ip: []const u8, ring_hint: usize) void {
        if (comptime !tlsopt.enabled) {
            stream.close(self.io);
            return;
        }
        // The OpenSSL socket fd is the platform handle of the accepted stream.
        // On POSIX the handle is already an integer fd; on Windows it's a
        // pointer-sized HANDLE. Branch at comptime so both compile.
        const handle = stream.socket.handle;
        const fd: c_int = switch (@typeInfo(@TypeOf(handle))) {
            .pointer => @intCast(@intFromPtr(handle)),
            else => @intCast(handle),
        };
        var conn = ctx.accept(fd) catch {
            stream.close(self.io);
            return;
        };
        defer {
            conn.close();
            stream.close(self.io);
        }

        var r_buf: [16 * 1024]u8 = undefined;
        var sr = conn.reader(&r_buf);
        const r = &sr.interface;

        var w_buf: [16 * 1024]u8 = undefined;
        var sw = conn.writer(&w_buf);
        const w = &sw.interface;

        self.serveLoop(r, w, peer_ip, true, ring_hint);
    }

    /// The keepalive request loop, working over any Io.Reader/Io.Writer pair.
    fn serveLoop(
        self: *Engine,
        r: *Io.Reader,
        w: *Io.Writer,
        peer_ip: []const u8,
        client_was_tls: bool,
        ring_hint: usize,
    ) void {
        var served: usize = 0;
        loop: while (served < MAX_KEEPALIVE_REQUESTS) : (served += 1) {
            var arena = std.heap.ArenaAllocator.init(self.gpa);
            defer arena.deinit();
            const a = arena.allocator();

            // Start with a modest buffer that covers the overwhelming majority
            // of requests (headers + small JSON bodies). Grow geometrically up
            // to MAX_REQUEST_BYTES only when a request actually needs it — this
            // avoids a 1 MB allocation + zero-fill on every request.
            var buf = a.alloc(u8, INITIAL_REQUEST_BYTES) catch return;
            var total: usize = 0;

            var req: http.Request = while (true) {
                if (total >= buf.len) {
                    if (buf.len >= MAX_REQUEST_BYTES) {
                        self.sendError(w, 431, "Request Header Fields Too Large", false);
                        return;
                    }
                    // Headers not complete yet and buffer full: grow. Safe here
                    // because no parsed slices are held during the header read.
                    const new_len = @min(buf.len * 2, MAX_REQUEST_BYTES);
                    buf = a.realloc(buf, new_len) catch return;
                }
                const n = readSome(r, buf[total..]) catch return;
                if (n == 0) return; // client closed
                total += n;

                if (http.parse(buf[0..total])) |parsed| {
                    break parsed;
                } else |err| switch (err) {
                    error.Incomplete => continue,
                    else => {
                        self.sendError(w, 400, "Bad Request", false);
                        return;
                    },
                }
            };

            if (req.contentLength()) |clen| {
                const need = req.body_offset + clen;

                // If the declared body won't fit, grow once up front and
                // re-parse so `req`'s borrowed slices point into the new buffer.
                if (need > buf.len) {
                    if (need > MAX_REQUEST_BYTES) {
                        self.sendError(w, 413, "Request Entity Too Large", false);
                        return;
                    }
                    const target = @min(
                        std.math.ceilPowerOfTwo(usize, need) catch MAX_REQUEST_BYTES,
                        MAX_REQUEST_BYTES,
                    );
                    buf = a.realloc(buf, target) catch return;
                    req = http.parse(buf[0..total]) catch {
                        self.sendError(w, 400, "Bad Request", false);
                        return;
                    };
                }

                while (total < need and total < buf.len) {
                    const n = readSome(r, buf[total..]) catch break;
                    if (n == 0) break;
                    total += n;
                }
            }

            const keep_alive = self.dispatch(a, &req, buf[0..total], r, w, peer_ip, client_was_tls, ring_hint);
            if (!keep_alive) return;
            continue :loop;
        }
    }

    fn dispatch(
        self: *Engine,
        a: std.mem.Allocator,
        req: *const http.Request,
        raw: []const u8,
        client_r: *Io.Reader,
        w: *Io.Writer,
        peer_ip: []const u8,
        client_was_tls: bool,
        ring_hint: usize,
    ) bool {
        const start_us = Clock.nowUs(self.io);
        self.stats.incTotal();

        const path = pathOf(req.target);
        // Resolve the real client IP: the verified TCP peer address, with
        // X-Forwarded-For honoured only when the peer is a trusted proxy.
        const client_ip = clientIp(req, self.trusted_proxy_cidrs, peer_ip);
        const client_ka = req.keepAlive();

        // ── /sentry-admin/* (STUB — Phase 3) ──────────────────────────────
        // Real admin API arrives in Phase 3 (admin.core.zig). For now every
        // admin request returns 403 Forbidden so the path is never silently
        // available without authentication.
        if (std.mem.startsWith(u8, path, "/sentry-admin")) {
            self.sendError(w, 403, "Forbidden", false);
            self.finishLog(req, client_ip, "admin", .blocked, 403, start_us, ring_hint);
            self.stats.incBlocked();
            return false;
        }

        // ── /sentry-status (JSON) ─────────────────────────────────────────
        if (status_mod.isStatusPath(path)) {
            if (!self.isMonitoringAllowed(client_ip)) {
                self.sendError(w, 403, "Forbidden", client_ka);
                self.finishLog(req, client_ip, "status", .blocked, 403, start_us, ring_hint);
                self.stats.incBlocked();
                return client_ka;
            }
            self.serveStatus(w, client_ka);
            self.finishLog(req, client_ip, "status", .success, 200, start_us, ring_hint);
            self.stats.incSuccess();
            return client_ka;
        }

        // ── /sentry-metrics (Prometheus) ──────────────────────────────────
        if (status_mod.isMetricsPath(path)) {
            if (!self.isMonitoringAllowed(client_ip)) {
                self.sendError(w, 403, "Forbidden", client_ka);
                self.finishLog(req, client_ip, "metrics", .blocked, 403, start_us, ring_hint);
                self.stats.incBlocked();
                return client_ka;
            }
            self.serveMetrics(w, client_ka);
            self.finishLog(req, client_ip, "metrics", .success, 200, start_us, ring_hint);
            self.stats.incSuccess();
            return client_ka;
        }

        // ── Route match ────────────────────────────────────────────────────
        const m = matchService(self.cfg, path) orelse {
            self.sendError(w, 404, "Not Found", client_ka);
            self.finishLog(req, client_ip, "-", .failed, 404, start_us, ring_hint);
            self.stats.incFailed();
            return client_ka;
        };
        const svc = m.service;

        // ── Body size guard (H1 fix) ─────────────────────────────────────
        if (svc.max_body_bytes > 0) {
            bodyguard.checkContentLength(req.contentLength(), svc.max_body_bytes) catch {
                self.sendError(w, 413, "Request Entity Too Large", client_ka);
                self.finishLog(req, client_ip, svc.name, .blocked, 413, start_us, ring_hint);
                self.stats.incBlocked();
                return client_ka;
            };
        }

        // ── Rate limit ───────────────────────────────────────────────────
        if (self.cfg.base.rate_limit_mode != .disabled) {
            if (self.limiter.isSpamming(client_ip, svc.rate_limit, svc.name)) {
                const retry = self.limiter.retryAfterSeconds(client_ip, svc.name);
                self.sendRateLimited(w, retry, svc.rate_limit, client_ka);
                self.finishLog(req, client_ip, svc.name, .blocked, 429, start_us, ring_hint);
                self.stats.incBlocked();
                return client_ka;
            }
        }

        // ── Auth (STUB — Phase 2) ─────────────────────────────────────────
        // Real JWT validation arrives in Phase 2 (auth.middlewares.zig). Until
        // then, services with auth_required=true reject every request — better
        // than accidentally forwarding unauthenticated traffic.
        if (svc.auth_required) {
            self.sendUnauthorized(w, client_ka);
            self.finishLog(req, client_ip, svc.name, .blocked, 401, start_us, ring_hint);
            self.stats.incBlocked();
            return client_ka;
        }

        const forward_path = if (svc.strip_prefix) m.stripped_path else path;

        // ── Protocol detection (Phase 5) ──────────────────────────────────
        const protocol = streaming.detectProtocol(req);

        if (protocol == .websocket) {
            const upstream = streaming.dialUpstream(self.io, svc) catch {
                self.sendError(w, 502, "Bad Gateway", false);
                self.finishLog(req, client_ip, svc.name, .failed, 502, start_us, ring_hint);
                self.stats.incFailed();
                return false;
            };
            self.stats.streamOpened();
            // The .forwarded "open" log was removed: the terminal log after
            // the tunnel closes is the single source of truth for a WebSocket
            // request, matching plain HTTP requests' one-log-per-request rule.

            const status_code = streaming.proxyWebSocket(
                self.io,
                a,
                upstream,
                req,
                raw,
                forward_path,
                w,
                client_r,
            ) catch 502;

            self.stats.streamClosed();
            const ws_status: RequestStatus = if (status_code == 101) .success else .failed;
            self.finishLog(req, client_ip, svc.name, ws_status, status_code, start_us, ring_hint);
            if (ws_status == .success) self.stats.incSuccess() else self.stats.incFailed();
            return false;
        }

        // ── Regular HTTP / SSE proxy ──────────────────────────────────────
        const result = proxy.forward(
            self.io,
            a,
            self.pool,
            svc,
            req,
            raw,
            forward_path,
            w,
            client_ka,
            peer_ip,
            client_was_tls,
        ) catch |err| {
            const code: u16 = switch (err) {
                error.TlsNotSupported => 501,
                error.UpstreamResolveFailed, error.UpstreamConnectFailed => 502,
                error.UpstreamReadFailed, error.UpstreamWriteFailed => 502,
            };
            self.sendError(w, code, statusText(code), client_ka);
            self.finishLog(req, client_ip, svc.name, .failed, code, start_us, ring_hint);
            self.stats.incFailed();
            return client_ka;
        };

        const is_streaming_response = !result.client_keep_alive and
            (streaming.isGrpcResponse2(req) or protocol == .sse);
        if (is_streaming_response) {
            self.stats.streamOpened();
            self.stats.streamClosed();
        }

        const log_status: RequestStatus = if (result.status >= 200 and result.status < 400)
            .success
        else
            .failed;
        self.finishLog(req, client_ip, svc.name, log_status, result.status, start_us, ring_hint);
        if (log_status == .success) self.stats.incSuccess() else self.stats.incFailed();

        return result.client_keep_alive;
    }

    /// Check if a client IP is allowed to access monitoring endpoints.
    fn isMonitoringAllowed(self: *Engine, ip: []const u8) bool {
        // If no monitoring CIDRs configured, allow all (backwards compat).
        // In production, operators should set [monitoring] allowed_cidrs.
        if (self.monitoring_cidrs.len == 0) return true;
        return ipacl.matchesAny(ip, self.monitoring_cidrs);
    }

    fn finishLog(
        self: *Engine,
        req: *const http.Request,
        client_ip: []const u8,
        service: []const u8,
        status: RequestStatus,
        http_status: u16,
        start_us: i64,
        ring_hint: usize,
    ) void {
        const now_ms = Clock.nowMs(self.io);
        const latency: u64 = @intCast(@max(0, Clock.nowUs(self.io) - start_us));
        const entry = logger_mod.LogEntry{
            .client_ip = client_ip,
            .method = req.method,
            .path = req.target,
            .service = service,
            .user_agent = req.header("user-agent") orelse "",
            .status = status,
            .http_status = http_status,
            .latency_us = latency,
            .timestamp_s = @intCast(@divFloor(now_ms, 1000)),
            .timestamp_ms = @intCast(@mod(now_ms, 1000)),
        };
        self.logger.log(&entry, ring_hint);
    }

    fn serveStatus(self: *Engine, w: *Io.Writer, keep_alive: bool) void {
        var body_buf: [1024]u8 = undefined;
        const idle = self.pool.idleCount();
        const base = self.stats.render(self.cfg.server.name, Clock.nowS(self.io), body_buf[0..512]);
        var out: [1024]u8 = undefined;
        const trimmed = base[0 .. base.len - 1]; // drop trailing '}'
        const body = std.fmt.bufPrint(&out, "{s},\"pool_idle\":{d}}}", .{ trimmed, idle }) catch base;
        self.sendJson(w, 200, "OK", body, keep_alive);
    }

    fn serveMetrics(self: *Engine, w: *Io.Writer, keep_alive: bool) void {
        _ = keep_alive;
        var body_buf: [4096]u8 = undefined;
        const body = self.stats.renderPrometheus(self.cfg.server.name, Clock.nowS(self.io), &body_buf);
        w.print(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n" ++
                "Content-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ body.len, body },
        ) catch return;
        w.flush() catch return;
    }

    fn sendRateLimited(self: *Engine, w: *Io.Writer, retry_after_s: u32, limit: u32, keep_alive: bool) void {
        // Add 1–5 second random jitter to prevent synchronized retry storms
        // and prevent bucket-state fingerprinting (H6 fix)
        var jitter_buf: [1]u8 = undefined;
        self.io.random(&jitter_buf);
        const jitter: u32 = (jitter_buf[0] % 5) + 1;
        const jittered_retry = retry_after_s + jitter;

        // Round limit to nearest 10 to avoid leaking exact bucket capacity
        const rounded_limit = if (limit >= 10) (limit / 10) * 10 else limit;

        const body = "{\"error\":\"Too Many Requests\",\"status\":429}";
        w.print(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n" ++
                "Retry-After: {d}\r\nX-RateLimit-Limit: {d}\r\nX-RateLimit-Remaining: 0\r\n" ++
                "Content-Length: {d}\r\nConnection: {s}\r\n\r\n{s}",
            .{ jittered_retry, rounded_limit, body.len, connHeader(keep_alive), body },
        ) catch return;
        w.flush() catch return;
    }

    fn sendUnauthorized(self: *Engine, w: *Io.Writer, keep_alive: bool) void {
        _ = self;
        const body = "{\"error\":\"Unauthorized\",\"status\":401}";
        w.print(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n" ++
                "WWW-Authenticate: Bearer\r\nContent-Length: {d}\r\nConnection: {s}\r\n\r\n{s}",
            .{ body.len, connHeader(keep_alive), body },
        ) catch return;
        w.flush() catch return;
    }

    fn sendJson(self: *Engine, w: *Io.Writer, code: u16, reason: []const u8, body: []const u8, keep_alive: bool) void {
        _ = self;
        w.print(
            "HTTP/1.1 {d} {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: {s}\r\n\r\n{s}",
            .{ code, reason, body.len, connHeader(keep_alive), body },
        ) catch return;
        w.flush() catch return;
    }

    fn sendError(self: *Engine, w: *Io.Writer, code: u16, msg: []const u8, keep_alive: bool) void {
        var body_buf: [512]u8 = undefined;
        const body = std.fmt.bufPrint(body_buf[0..], "{{\"error\":\"{s}\",\"status\":{d}}}", .{ msg, code }) catch return;
        self.sendJson(w, code, msg, body, keep_alive);
    }
};

fn connHeader(keep_alive: bool) []const u8 {
    return if (keep_alive) "keep-alive" else "close";
}

/// Format the IP portion (no port) of a peer `IpAddress` into `buf`, returning
/// the slice. IPv4 → "a.b.c.d"; IPv6 → canonical hex without brackets/port.
/// On any formatting failure, returns "unknown".
fn peerIpStr(addr: net.IpAddress, buf: []u8) []const u8 {
    switch (addr) {
        .ip4 => |ip4| {
            const b = ip4.bytes;
            return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch "unknown";
        },
        .ip6 => |ip6| {
            // IPv4-mapped IPv6 (::ffff:a.b.c.d) → present as plain IPv4 so the
            // CIDR/rate-limit logic (IPv4-only) keys on the real address.
            if (std.mem.eql(u8, ip6.bytes[0..12], &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff })) {
                const b = ip6.bytes[12..];
                return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch "unknown";
            }
            // Full IPv6: format as colon-separated hextets (no port).
            var w = std.Io.Writer.fixed(buf);
            const b = ip6.bytes;
            var i: usize = 0;
            while (i < 16) : (i += 2) {
                if (i != 0) w.writeByte(':') catch return "unknown";
                const hextet: u16 = (@as(u16, b[i]) << 8) | b[i + 1];
                w.print("{x}", .{hextet}) catch return "unknown";
            }
            return w.buffered();
        },
    }
}

fn clientIp(req: *const http.Request, trusted_cidrs: []const ipacl.Ipv4Cidr, peer_ip: []const u8) []const u8 {
    // Only trust XFF/X-Real-IP if the direct TCP peer is a trusted proxy
    const peer_trusted = trusted_cidrs.len > 0 and
        ipacl.matchesAny(peer_ip, trusted_cidrs);

    if (peer_trusted) {
        if (req.header("x-forwarded-for")) |xff| {
            // Take the rightmost (last) IP — the one added by the trusted proxy,
            // rather than the leftmost which the client can freely inject.
            const last_comma = std.mem.lastIndexOfScalar(u8, xff, ',');
            const candidate = if (last_comma) |i|
                std.mem.trim(u8, xff[i + 1 ..], " \t")
            else
                std.mem.trim(u8, xff, " \t");
            if (isValidIpStr(candidate)) return candidate;
        }
        if (req.header("x-real-ip")) |ip| {
            const trimmed = std.mem.trim(u8, ip, " \t");
            if (isValidIpStr(trimmed)) return trimmed;
        }
    }
    // Default: use peer address (or "unknown" if not available)
    return peer_ip;
}

/// Validate that a string looks like a plausible IPv4 address.
fn isValidIpStr(s: []const u8) bool {
    if (s.len == 0 or s.len > 45) return false; // max IPv6 length
    return ipacl.parseIpv4(s) != null;
}

fn readSome(r: *Io.Reader, dest: []u8) !usize {
    if (r.bufferedLen() == 0) {
        r.fillMore() catch |err| switch (err) {
            error.EndOfStream => return 0,
            else => return err,
        };
    }
    const available = r.buffered();
    const n = @min(available.len, dest.len);
    if (n == 0) return 0;
    @memcpy(dest[0..n], available[0..n]);
    r.toss(n);
    return n;
}

fn pathOf(target: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, target, '?')) |q| return target[0..q];
    return target;
}

/// Result of a successful service match.
const Match = struct {
    service: *const types.ServiceConfig,
    /// Path with the matched mount stripped off. Identical to the original
    /// path when the matched service is the catch-all "root".
    stripped_path: []const u8,
};

/// Pick the service whose mount is the longest prefix of `path`. The mount of
/// service "root" is "/", everything else mounts at "/" ++ name. Matching
/// requires a path-segment boundary, so "/api" and "/api/x" both match service
/// "api" but "/apiX" does not.
fn matchService(cfg: *const GatewayConfig, path: []const u8) ?Match {
    var best: ?*const types.ServiceConfig = null;
    var best_mount_len: usize = 0;

    var it = cfg.services.iterator();
    while (it.next()) |entry| {
        const svc = entry.value_ptr;
        const mount_len: usize = if (std.mem.eql(u8, svc.name, "root")) 1 else svc.name.len + 1;
        if (!serviceMatches(path, svc.name)) continue;
        if (mount_len <= best_mount_len and best != null) continue;
        best = svc;
        best_mount_len = mount_len;
    }

    const svc = best orelse return null;
    const stripped: []const u8 = blk: {
        if (std.mem.eql(u8, svc.name, "root")) break :blk path;
        const after = path[best_mount_len..];
        // Preserve URL semantics — never forward an empty path; "/" instead.
        break :blk if (after.len == 0) "/" else after;
    };
    return .{ .service = svc, .stripped_path = stripped };
}

/// Boundary-aware prefix test. "root" matches any absolute path; named
/// services match exact mount or any path under it.
fn serviceMatches(path: []const u8, name: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    if (std.mem.eql(u8, name, "root")) return true;
    if (path.len < name.len + 1) return false;
    if (!std.mem.eql(u8, path[1 .. name.len + 1], name)) return false;
    if (path.len == name.len + 1) return true; // exact match
    return path[name.len + 1] == '/'; // segment boundary
}

fn statusText(code: u16) []const u8 {
    return switch (code) {
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        else => "Error",
    };
}

/// Construct the TLS server context if `[server] ssl_enabled` is set in the
/// config. Returns null when TLS is not requested. Returns an error when TLS
/// is requested but the binary was built without `-Dtls=true`, or when
/// cert/key paths are missing.
///
/// The actual `tls.SslContext.init` reference is wrapped in `if (comptime
/// tlsopt.enabled)` — when the flag is off the body is dead code, so the
/// inert stub from `tlsopt.core.zig`'s else branch (which has no `init`
/// method) is never type-checked against the real call site.
fn maybeInitTls(cfg: *const GatewayConfig) !?tls.SslContext {
    if (!cfg.server.ssl_enabled) return null;

    if (comptime tlsopt.enabled) {
        const cert = cfg.server.cert_path orelse {
            std.debug.print(
                "[sentrygate] ssl_enabled=true but [server] cert_path is not set\n",
                .{},
            );
            return error.TlsCertPathRequired;
        };
        const key = cfg.server.key_path orelse {
            std.debug.print(
                "[sentrygate] ssl_enabled=true but [server] key_path is not set\n",
                .{},
            );
            return error.TlsKeyPathRequired;
        };
        return try tls.SslContext.init(.{ .cert_path = cert, .key_path = key });
    }

    std.debug.print(
        "[sentrygate] ssl_enabled=true but binary was built without -Dtls=true. " ++
            "Either rebuild with `zig build -Dtls=true` or set ssl_enabled=false in your config.\n",
        .{},
    );
    return error.TlsNotCompiledIn;
}

test "pathOf strips query" {
    try std.testing.expectEqualStrings("/api", pathOf("/api?x=1"));
    try std.testing.expectEqualStrings("/api", pathOf("/api"));
}

test "clientIp reads x-forwarded-for only from trusted proxy" {
    var req = http.Request{ .method = "GET", .target = "/", .version = "HTTP/1.1" };
    req.headers[0] = .{ .name = "X-Forwarded-For", .value = "203.0.113.5, 10.0.0.1" };
    req.header_count = 1;

    // Without trusted proxies, XFF is ignored and peer_ip is used
    try std.testing.expectEqualStrings("192.168.1.1", clientIp(&req, &.{}, "192.168.1.1"));

    // With trusted proxies, rightmost IP from XFF is used
    const cidrs = [_]ipacl.Ipv4Cidr{ipacl.Ipv4Cidr.parse("192.168.0.0/16").?};
    try std.testing.expectEqualStrings("10.0.0.1", clientIp(&req, &cidrs, "192.168.1.1"));
}

test "clientIp falls back to peer_ip" {
    const req = http.Request{ .method = "GET", .target = "/", .version = "HTTP/1.1" };
    try std.testing.expectEqualStrings("10.0.0.5", clientIp(&req, &.{}, "10.0.0.5"));
}

test "connHeader maps bool" {
    try std.testing.expectEqualStrings("keep-alive", connHeader(true));
    try std.testing.expectEqualStrings("close", connHeader(false));
}

test "peerIpStr formats ipv4 without port" {
    var buf: [64]u8 = undefined;
    const addr: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 5 }, .port = 54321 } };
    try std.testing.expectEqualStrings("203.0.113.5", peerIpStr(addr, &buf));
}

test "peerIpStr unwraps ipv4-mapped ipv6 to plain ipv4" {
    var buf: [64]u8 = undefined;
    var bytes: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 7 };
    const addr: net.IpAddress = .{ .ip6 = .{ .port = 443, .bytes = bytes } };
    try std.testing.expectEqualStrings("10.0.0.7", peerIpStr(addr, &buf));
    _ = &bytes;
}

test "peerIpStr formats full ipv6 without port" {
    var buf: [64]u8 = undefined;
    // 2001:db8::1
    const bytes: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const addr: net.IpAddress = .{ .ip6 = .{ .port = 8443, .bytes = bytes } };
    const out = peerIpStr(addr, &buf);
    // No port suffix, colon-separated hextets.
    try std.testing.expect(std.mem.indexOfScalar(u8, out, '.') == null);
    try std.testing.expect(std.mem.startsWith(u8, out, "2001:db8:"));
}
