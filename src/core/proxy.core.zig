//! Upstream proxy for SentryGate v2 (Phase 3).
//!
//! Reuses keepalive connections from a per-service connection pool, forwards
//! the (possibly prefix-stripped) request, parses the upstream response with
//! proper HTTP/1.1 body framing (Content-Length / chunked / until-close), and
//! relays exactly that many bytes back to the client — so neither connection
//! has to be closed to delimit the response.
//!
//! Targets Zig 0.16's Io-based networking (`std.Io.net`). TLS upstreams
//! (https://) are not supported yet — that lands with `tls.zig` in Phase 4.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const types = @import("type.core.zig");
const http = @import("http.core.zig");
const pool_mod = @import("pool.core.zig");

const TargetUrl = types.TargetUrl;
const ServiceConfig = types.ServiceConfig;
const ConnectionPool = pool_mod.ConnectionPool;

pub const ProxyError = error{
    TlsNotSupported,
    UpstreamResolveFailed,
    UpstreamConnectFailed,
    UpstreamWriteFailed,
    UpstreamReadFailed,
};

pub const ProxyResult = struct {
    /// HTTP status code returned by the upstream (0 if never received).
    status: u16,
    /// Whether the client connection may be kept alive after this exchange.
    client_keep_alive: bool,
};

/// Forward a parsed client request to `svc`'s upstream and relay the response
/// to the client writer.
///
/// `io`             Io instance driving socket operations
/// `alloc`          per-request scratch allocator
/// `pool`           shared upstream connection pool
/// `svc`            matched service config
/// `req`            parsed client request (borrows from `client_buf`)
/// `client_buf`     raw client bytes (headers + any body already read)
/// `forward_path`   path to send upstream (already prefix-stripped if needed)
/// `client_w`       buffered writer over the client connection
/// `client_keep_alive` whether the client asked to keep its connection alive
pub fn forward(
    io: Io,
    alloc: std.mem.Allocator,
    pool: *ConnectionPool,
    svc: *const ServiceConfig,
    req: *const http.Request,
    client_buf: []const u8,
    forward_path: []const u8,
    client_w: *Io.Writer,
    client_keep_alive: bool,
) ProxyError!ProxyResult {
    const url = TargetUrl.parse(svc.target) catch return error.UpstreamConnectFailed;
    if (url.tls) return error.TlsNotSupported;

    // Pool key is the upstream authority "host:port".
    var key_buf: [320]u8 = undefined;
    const key = std.fmt.bufPrint(&key_buf, "{s}:{d}", .{ url.host, url.port }) catch
        return error.UpstreamConnectFailed;

    const now_ms = types.Clock.nowMs(io);

    // Try a pooled connection first, fall back to dialing a fresh one.
    var from_pool = true;
    var upstream = pool.checkout(key, now_ms) orelse blk: {
        from_pool = false;
        break :blk connectUpstream(io, url) catch |err| switch (err) {
            error.UpstreamResolveFailed => return error.UpstreamResolveFailed,
            else => return error.UpstreamConnectFailed,
        };
    };

    // One retry: a pooled connection may have been closed by the upstream
    // since we last used it. If the first write fails and it came from the
    // pool, dial fresh and try once more.
    const result = exchange(io, alloc, upstream, url, req, client_buf, forward_path, client_w) catch |err| {
        upstream.close(io);
        if (from_pool) {
            from_pool = false;
            upstream = connectUpstream(io, url) catch |e| switch (e) {
                error.UpstreamResolveFailed => return error.UpstreamResolveFailed,
                else => return error.UpstreamConnectFailed,
            };
            const r2 = exchange(io, alloc, upstream, url, req, client_buf, forward_path, client_w) catch |e2| {
                upstream.close(io);
                return e2;
            };
            finishUpstream(io, pool, key, upstream, r2.upstream_keep_alive, now_ms);
            return .{ .status = r2.status, .client_keep_alive = client_keep_alive and r2.client_ok and r2.self_delimited };
        }
        return err;
    };

    finishUpstream(io, pool, key, upstream, result.upstream_keep_alive, now_ms);
    return .{ .status = result.status, .client_keep_alive = client_keep_alive and result.client_ok and result.self_delimited };
}

const Exchange = struct {
    status: u16,
    upstream_keep_alive: bool,
    /// Whether the response was relayed to the client without error.
    client_ok: bool,
    /// Whether the response is self-delimiting (Content-Length/chunked/none).
    /// An until-close response has no delimiter, so the client connection must
    /// be closed for the client to know the body ended.
    self_delimited: bool,
};

/// Return the upstream connection to the pool if it can be reused, else close.
fn finishUpstream(
    io: Io,
    pool: *ConnectionPool,
    key: []const u8,
    upstream: net.Stream,
    keep_alive: bool,
    now_ms: i64,
) void {
    if (keep_alive) {
        pool.checkin(key, upstream, now_ms);
    } else {
        upstream.close(io);
    }
}

/// Perform one request/response over `upstream`, relaying the response to the
/// client. Does not close or pool the upstream — the caller decides based on
/// `upstream_keep_alive`.
fn exchange(
    io: Io,
    alloc: std.mem.Allocator,
    upstream: net.Stream,
    url: TargetUrl,
    req: *const http.Request,
    client_buf: []const u8,
    forward_path: []const u8,
    client_w: *Io.Writer,
) !Exchange {
    // Send request head + client body upstream.
    const head = buildRequestHead(alloc, url, req, forward_path) catch
        return error.UpstreamWriteFailed;
    const body = client_buf[req.body_offset..];

    var w_buf: [16 * 1024]u8 = undefined;
    var uw = upstream.writer(io, &w_buf);
    const w = &uw.interface;
    w.writeAll(head) catch return error.UpstreamWriteFailed;
    if (body.len > 0) w.writeAll(body) catch return error.UpstreamWriteFailed;
    w.flush() catch return error.UpstreamWriteFailed;

    // Read + parse the response head.
    var r_buf: [16 * 1024]u8 = undefined;
    var ur = upstream.reader(io, &r_buf);
    const r = &ur.interface;

    const resp = readResponseHead(r) catch return error.UpstreamReadFailed;
    const is_head = std.ascii.eqlIgnoreCase(req.method, "HEAD");
    const framing = resp.framing(is_head);

    // Compute the keepalive decision and status BEFORE relaying: resp's header
    // and version slices borrow from the reader buffer, which relay() consumes
    // via toss(). Reading them after relay() would be a use-after-free.
    const self_delimited = framing != .until_close;
    const upstream_ka = resp.upstreamKeepAlive();
    const status = resp.status;

    // Relay the full response (head + framed body) to the client.
    var client_ok = true;
    relay(r, client_w, resp, framing) catch {
        client_ok = false;
    };
    client_w.flush() catch {
        client_ok = false;
    };

    // Upstream is reusable only if it advertised keep-alive AND the body was
    // delimited (until_close means the upstream will close anyway).
    const keep = upstream_ka and self_delimited and client_ok;
    return .{
        .status = status,
        .upstream_keep_alive = keep,
        .client_ok = client_ok,
        .self_delimited = self_delimited,
    };
}

/// Read from `r` until the response header block is complete, then parse it.
fn readResponseHead(r: *Io.Reader) !http.Response {
    while (true) {
        if (http.parseResponse(r.buffered())) |resp| {
            return resp;
        } else |err| switch (err) {
            error.Incomplete => {
                r.fillMore() catch return error.UpstreamReadFailed;
            },
            else => return error.UpstreamReadFailed,
        }
    }
}

/// Relay the response head plus exactly the framed body bytes to the client.
fn relay(r: *Io.Reader, w: *Io.Writer, resp: http.Response, framing: http.BodyFraming) !void {
    // The buffered reader currently holds the head (and possibly some body).
    // Write the head bytes.
    const buffered = r.buffered();
    try w.writeAll(buffered[0..resp.body_offset]);
    // Consume the head from the reader so the remaining buffer is body.
    r.toss(resp.body_offset);

    switch (framing) {
        .none => {},
        .content_length => |len| try relayN(r, w, len),
        .until_close => {
            _ = r.streamRemaining(w) catch {};
        },
        .chunked => try relayChunked(r, w),
    }
}

/// Relay exactly `n` body bytes, pulling more from the socket as needed.
fn relayN(r: *Io.Reader, w: *Io.Writer, n: usize) !void {
    var remaining = n;
    while (remaining > 0) {
        if (r.bufferedLen() == 0) try r.fillMore();
        const avail = r.buffered();
        if (avail.len == 0) return; // upstream closed early
        const take = @min(avail.len, remaining);
        try w.writeAll(avail[0..take]);
        r.toss(take);
        remaining -= take;
    }
}

/// Relay a chunked body verbatim (including chunk framing) until the
/// terminating zero-length chunk.
fn relayChunked(r: *Io.Reader, w: *Io.Writer) !void {
    while (true) {
        // Read a chunk-size line.
        const line = readLine(r) catch return;
        try w.writeAll(line);
        try w.writeAll("\r\n");

        // Parse the hex size (ignore any chunk extensions after ';').
        const semi = std.mem.indexOfScalar(u8, line, ';') orelse line.len;
        const size_str = std.mem.trim(u8, line[0..semi], " \t");
        const size = std.fmt.parseInt(usize, size_str, 16) catch return;

        if (size == 0) {
            // Last chunk — relay trailing CRLF (and any trailers) then stop.
            const trailer = readLine(r) catch "";
            try w.writeAll(trailer);
            try w.writeAll("\r\n");
            return;
        }

        // Relay the chunk data + its trailing CRLF.
        try relayN(r, w, size);
        const crlf = readLine(r) catch "";
        try w.writeAll(crlf);
        try w.writeAll("\r\n");
    }
}

/// Read a single CRLF-terminated line (without the CRLF) from the reader.
/// Returns a slice of a static buffer (valid until the next call to readLine).
var line_buf: [8192]u8 = undefined;

fn readLine(r: *Io.Reader) ![]const u8 {
    while (std.mem.indexOfScalar(u8, r.buffered(), '\n') == null) {
        try r.fillMore();
    }
    const buf = r.buffered();
    const nl = std.mem.indexOfScalar(u8, buf, '\n').?;
    var line_len = nl;
    if (line_len > 0 and buf[line_len - 1] == '\r') line_len -= 1;
    // Copy into static buffer before tossing (toss invalidates the reader slice).
    const copy_len = @min(line_len, line_buf.len);
    @memcpy(line_buf[0..copy_len], buf[0..copy_len]);
    r.toss(nl + 1);
    return line_buf[0..copy_len];
}

/// Connect to the upstream. IP literals connect directly; hostnames resolve via
/// DNS and every returned address is attempted (handles dual-stack hosts).
fn connectUpstream(io: Io, url: TargetUrl) !net.Stream {
    const opts: net.IpAddress.ConnectOptions = .{ .mode = .stream };

    if (net.IpAddress.parseLiteral(url.host)) |literal| {
        var addr = literal;
        addr.setPort(url.port);
        return net.IpAddress.connect(&addr, io, opts) catch error.UpstreamConnectFailed;
    } else |_| {}

    const host = net.HostName.init(url.host) catch return error.UpstreamResolveFailed;
    return host.connect(io, url.port, opts) catch error.UpstreamConnectFailed;
}

/// Rebuild the request line + headers for the upstream.
/// - Replaces the request target with `forward_path`.
/// - Rewrites the Host header to the upstream host.
/// - Drops hop-by-hop headers; sends Connection: keep-alive for pooling.
fn buildRequestHead(
    alloc: std.mem.Allocator,
    url: TargetUrl,
    req: *const http.Request,
    forward_path: []const u8,
) ![]const u8 {
    var aw = std.Io.Writer.Allocating.init(alloc);
    const w = &aw.writer;

    try w.print("{s} {s} HTTP/1.1\r\n", .{ req.method, forward_path });

    if (isDefaultPort(url)) {
        try w.print("Host: {s}\r\n", .{url.host});
    } else {
        try w.print("Host: {s}:{d}\r\n", .{ url.host, url.port });
    }

    for (req.headers[0..req.header_count]) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "host")) continue;
        if (isHopByHop(h.name)) continue;
        try w.print("{s}: {s}\r\n", .{ h.name, h.value });
    }

    try w.writeAll("X-Forwarded-By: sentrygate\r\n");
    try w.writeAll("Connection: keep-alive\r\n");
    try w.writeAll("\r\n");

    return aw.written();
}

fn isDefaultPort(url: TargetUrl) bool {
    return (url.tls and url.port == 443) or (!url.tls and url.port == 80);
}

fn isHopByHop(name: []const u8) bool {
    const hop = [_][]const u8{
        "connection",          "keep-alive", "proxy-authenticate",
        "proxy-authorization", "te",         "trailers",
        "transfer-encoding",   "upgrade",
    };
    for (hop) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

test "isHopByHop matches known headers" {
    try std.testing.expect(isHopByHop("Connection"));
    try std.testing.expect(isHopByHop("transfer-encoding"));
    try std.testing.expect(!isHopByHop("Content-Type"));
}
