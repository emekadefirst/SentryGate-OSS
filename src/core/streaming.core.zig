//! Streaming protocol detection and proxying for SentryGate v2 (Phase 5).
//!
//! Covers:
//!   - WebSocket upgrades (HTTP → WebSocket tunnel)
//!   - Server-Sent Events / SSE (streaming HTTP response, no body delimiter)
//!   - gRPC passthrough (HTTP/2 application/grpc — forwarded as HTTP/1.1 here;
//!     full HTTP/2 framing is Phase 4's HTTP/2 work; Phase 5 ensures grpc
//!     content-type routing works correctly over HTTP/1.1)
//!
//! All streaming connections are logged with RequestStatus.FORWARDED on open
//! and SUCCESS/FAILED on close.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const http = @import("http.core.zig");
const types = @import("types.core.zig");
const pool_mod = @import("pool.core.zig");

const ServiceConfig = types.ServiceConfig;

// ── Protocol detection ────────────────────────────────────────────────────

pub const Protocol = enum {
    http,
    websocket,
    sse,
    grpc,
};

/// Detect whether a request wants to upgrade to a streaming protocol.
pub fn detectProtocol(req: *const http.Request) Protocol {
    // WebSocket: "Upgrade: websocket" + "Connection: Upgrade"
    if (req.header("upgrade")) |upg| {
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, upg, " \t"), "websocket"))
            return .websocket;
    }

    // SSE: "Accept: text/event-stream"
    if (req.header("accept")) |acc| {
        if (std.mem.indexOf(u8, acc, "text/event-stream") != null)
            return .sse;
    }

    // gRPC: Content-Type starts with "application/grpc"
    if (req.header("content-type")) |ct| {
        if (std.mem.startsWith(u8, ct, "application/grpc"))
            return .grpc;
    }

    return .http;
}

/// True if the request's path explicitly ends with a websocket pattern
/// (e.g. service config has `websocket = true`). This is checked when the
/// Upgrade header alone is insufficient (e.g. some clients omit it).
pub fn isWebSocketPath(path: []const u8) bool {
    return std.mem.endsWith(u8, path, "/ws") or
        std.mem.endsWith(u8, path, "/socket") or
        std.mem.endsWith(u8, path, "/websocket");
}

// ── WebSocket proxy ───────────────────────────────────────────────────────

pub const WebSocketError = error{
    UpstreamConnectFailed,
    UpstreamWriteFailed,
    UpstreamReadFailed,
    UpgradeRejected,
};

/// Proxy a WebSocket upgrade + tunnel bidirectional byte stream.
///
/// 1. Forward the upgrade request to upstream.
/// 2. If upstream responds 101 Switching Protocols, relay it to the client.
/// 3. Enter a bidirectional tunnel: copy client→upstream and upstream→client
///    concurrently until either side closes.
///
/// Returns the HTTP status code the upstream sent for the upgrade (101 on
/// success, or the rejection code). The connection is always closed after
/// this function returns.
pub fn proxyWebSocket(
    io: Io,
    alloc: std.mem.Allocator,
    upstream: net.Stream,
    req: *const http.Request,
    client_buf: []const u8,
    forward_path: []const u8,
    client_w: *Io.Writer,
    client_r: *Io.Reader,
) WebSocketError!u16 {
    // Forward the upgrade request head to upstream.
    const head = buildUpgradeHead(alloc, req, forward_path) catch
        return error.UpstreamWriteFailed;

    var uw_buf: [4096]u8 = undefined;
    var uw = upstream.writer(io, &uw_buf);
    uw.interface.writeAll(head) catch return error.UpstreamWriteFailed;
    // Forward any body bytes after the headers (unlikely for WS upgrade, but safe).
    const body = client_buf[req.body_offset..];
    if (body.len > 0) uw.interface.writeAll(body) catch return error.UpstreamWriteFailed;
    uw.interface.flush() catch return error.UpstreamWriteFailed;

    // Read upstream response head.
    var ur_buf: [4096]u8 = undefined;
    var ur = upstream.reader(io, &ur_buf);
    const resp = readResponseHead(&ur.interface) catch return error.UpstreamReadFailed;

    if (resp.status != 101) {
        // Upstream rejected the upgrade — relay the rejection to the client.
        relayResponseHead(&ur.interface, client_w, resp) catch {};
        client_w.flush() catch {};
        return resp.status;
    }

    // Relay 101 Switching Protocols to the client.
    relayResponseHead(&ur.interface, client_w, resp) catch return error.UpstreamWriteFailed;
    client_w.flush() catch return error.UpstreamWriteFailed;

    // Bidirectional tunnel: run two concurrent copy loops.
    var c2u_done = std.atomic.Value(bool){ .raw = false };
    var u2c_done = std.atomic.Value(bool){ .raw = false };

    // client → upstream
    var c2u = io.async(copyStream, .{
        client_r,
        &uw.interface,
        &c2u_done,
    });
    // upstream → client
    var u2c = io.async(copyStream, .{
        &ur.interface,
        client_w,
        &u2c_done,
    });

    // Wait for both directions to close.
    c2u.await(io);
    u2c.await(io);

    return 101;
}

/// Bidirectional copy loop: read from `r` and write to `w` until EOF.
fn copyStream(r: *Io.Reader, w: *Io.Writer, done: *std.atomic.Value(bool)) void {
    defer done.store(true, .release);
    defer w.flush() catch {};

    while (true) {
        if (r.bufferedLen() == 0) {
            r.fillMore() catch return; // EOF or error
        }
        const data = r.buffered();
        if (data.len == 0) return;
        w.writeAll(data) catch return;
        r.toss(data.len);
    }
}

// ── SSE proxy ─────────────────────────────────────────────────────────────

/// Proxy a Server-Sent Events response. SSE is just a persistent HTTP response
/// with `Content-Type: text/event-stream` and no Content-Length. The connection
/// stays open as the server pushes events.
///
/// We detect SSE on the *response* (the upstream sends `text/event-stream`),
/// switch to streaming mode for this connection only, and forward until either
/// side closes.
///
/// `upstream_resp_head` is the already-read response head. `upstream_reader`
/// is positioned at the response body start.
pub fn proxySSE(
    upstream_reader: *Io.Reader,
    client_w: *Io.Writer,
    resp: http.Response,
) void {
    // Relay the head first (already parsed but bytes still in the reader buffer).
    const buffered = upstream_reader.buffered();
    client_w.writeAll(buffered[0..resp.body_offset]) catch return;
    upstream_reader.toss(resp.body_offset);
    client_w.flush() catch return;

    // Stream the body (events) until the upstream closes.
    _ = upstream_reader.streamRemaining(client_w) catch {};
    client_w.flush() catch {};
}

// ── gRPC detection helper ─────────────────────────────────────────────────

/// Returns true if the upstream response indicates a gRPC response (so the
/// caller knows to treat the body as a gRPC stream rather than plain HTTP).
pub fn isGrpcResponse(resp: *const http.Response) bool {
    if (resp.header("content-type")) |ct| {
        return std.mem.startsWith(u8, ct, "application/grpc");
    }
    return false;
}

// ── Shared helpers ────────────────────────────────────────────────────────

/// Build the WebSocket upgrade request head to forward upstream.
fn buildUpgradeHead(alloc: std.mem.Allocator, req: *const http.Request, forward_path: []const u8) ![]const u8 {
    var aw = std.Io.Writer.Allocating.init(alloc);
    const w = &aw.writer;

    try w.print("{s} {s} HTTP/1.1\r\n", .{ req.method, forward_path });

    for (req.headers[0..req.header_count]) |h| {
        // Forward all headers including Upgrade, Connection, Sec-WebSocket-*
        try w.print("{s}: {s}\r\n", .{ h.name, h.value });
    }
    try w.writeAll("X-Forwarded-By: sentrygate\r\n");
    try w.writeAll("\r\n");

    return aw.written();
}

/// Read from `r` until the response header block is complete, then parse it.
fn readResponseHead(r: *Io.Reader) !http.Response {
    while (true) {
        if (http.parseResponse(r.buffered())) |resp| return resp else |err| switch (err) {
            error.Incomplete => r.fillMore() catch return error.UpstreamReadFailed,
            else => return error.UpstreamReadFailed,
        }
    }
}

/// Relay a response head to the client writer (writes raw head bytes from the
/// reader buffer up to `body_offset`).
fn relayResponseHead(r: *Io.Reader, w: *Io.Writer, resp: http.Response) !void {
    const buffered = r.buffered();
    try w.writeAll(buffered[0..resp.body_offset]);
    r.toss(resp.body_offset);
}

/// Connect a fresh upstream stream for a service (WebSocket/gRPC connections
/// must bypass the keepalive pool since they're long-lived and not reusable).
pub fn dialUpstream(io: Io, svc: *const ServiceConfig) !net.Stream {
    const url = try types.TargetUrl.parse(svc.target);
    if (url.tls) return error.UpstreamConnectFailed; // TLS is Phase 4+

    const opts: net.IpAddress.ConnectOptions = .{ .mode = .stream };
    if (net.IpAddress.parseLiteral(url.host)) |literal| {
        var addr = literal;
        addr.setPort(url.port);
        return net.IpAddress.connect(&addr, io, opts);
    } else |_| {}

    const host = net.HostName.init(url.host) catch return error.UpstreamConnectFailed;
    return host.connect(io, url.port, opts);
}

/// True if the *request* indicates a gRPC stream (for stats tracking on the
/// engine side, without needing the response).
pub fn isGrpcResponse2(req: *const http.Request) bool {
    if (req.header("content-type")) |ct| {
        return std.mem.startsWith(u8, ct, "application/grpc");
    }
    return false;
}

// ── Tests ─────────────────────────────────────────────────────────────────

const testing = std.testing;

test "detectProtocol websocket" {
    var req = http.Request{ .method = "GET", .target = "/ws", .version = "HTTP/1.1" };
    req.headers[0] = .{ .name = "Upgrade", .value = "websocket" };
    req.header_count = 1;
    try testing.expect(detectProtocol(&req) == .websocket);
}

test "detectProtocol sse" {
    var req = http.Request{ .method = "GET", .target = "/events", .version = "HTTP/1.1" };
    req.headers[0] = .{ .name = "Accept", .value = "text/event-stream" };
    req.header_count = 1;
    try testing.expect(detectProtocol(&req) == .sse);
}

test "detectProtocol grpc" {
    var req = http.Request{ .method = "POST", .target = "/svc/Method", .version = "HTTP/1.1" };
    req.headers[0] = .{ .name = "Content-Type", .value = "application/grpc+proto" };
    req.header_count = 1;
    try testing.expect(detectProtocol(&req) == .grpc);
}

test "detectProtocol plain http" {
    const req = http.Request{ .method = "GET", .target = "/api", .version = "HTTP/1.1" };
    try testing.expect(detectProtocol(&req) == .http);
}

test "isWebSocketPath" {
    try testing.expect(isWebSocketPath("/chat/ws"));
    try testing.expect(isWebSocketPath("/socket"));
    try testing.expect(!isWebSocketPath("/api/users"));
}

test "isGrpcResponse" {
    var resp = http.Response{ .version = "HTTP/1.1", .status = 200 };
    resp.headers[0] = .{ .name = "Content-Type", .value = "application/grpc+proto" };
    resp.header_count = 1;
    try testing.expect(isGrpcResponse(&resp));

    const plain = http.Response{ .version = "HTTP/1.1", .status = 200 };
    try testing.expect(!isGrpcResponse(&plain));
}
