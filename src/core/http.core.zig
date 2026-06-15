//! Minimal HTTP/1.1 request parser for SentryGate v2 Phase 1.
//!
//! Zero heap allocation: the parser borrows slices directly out of the caller's
//! read buffer. The caller owns the buffer; parsed slices are valid only as long
//! as that buffer lives.
//!
//! Phase 1 scope: request line (method, target, version) + headers. Body
//! handling is driven by the caller using `contentLength()` / the raw remainder.
//! Chunked decoding, trailers, and smuggling detection arrive in later phases.

const std = @import("std");

pub const ParseError = error{
    Incomplete, // headers not fully received yet — caller should read more
    MalformedRequestLine,
    MalformedHeader,
    TooManyHeaders,
    UriTooLong,
};

pub const MAX_HEADERS = 64;
pub const MAX_HEADER_NAME_LEN = 256;
pub const MAX_HEADER_VALUE_LEN = 8192;

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const Request = struct {
    method: []const u8,
    target: []const u8, // raw request target, e.g. "/api/v1?x=1"
    version: []const u8, // e.g. "HTTP/1.1"
    headers: [MAX_HEADERS]Header = undefined,
    header_count: usize = 0,
    /// Byte offset in the source buffer where the body begins (just past the
    /// blank line terminating the headers).
    body_offset: usize = 0,

    /// Case-insensitive header lookup. Returns the first matching value.
    pub fn header(self: *const Request, name: []const u8) ?[]const u8 {
        for (self.headers[0..self.header_count]) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Parse the Content-Length header, if present and valid.
    pub fn contentLength(self: *const Request) ?usize {
        const v = self.header("content-length") orelse return null;
        return std.fmt.parseInt(usize, std.mem.trim(u8, v, " \t"), 10) catch null;
    }

    /// True if the client requested connection keep-alive.
    /// HTTP/1.1 defaults to keep-alive unless `Connection: close`.
    pub fn keepAlive(self: *const Request) bool {
        if (self.header("connection")) |c| {
            if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, c, " \t"), "close")) return false;
            if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, c, " \t"), "keep-alive")) return true;
        }
        return std.mem.eql(u8, self.version, "HTTP/1.1");
    }
};

/// Parse an HTTP/1.1 request from `buf`. Returns `error.Incomplete` if the
/// header block (terminated by CRLFCRLF) has not fully arrived yet.
/// Strict mode: only accepts \r\n\r\n as header terminator to prevent
/// HTTP request smuggling (CL.TE / TE.CL attacks) when behind a strict proxy.
pub fn parse(buf: []const u8) ParseError!Request {
    // Find end of header block: "\r\n\r\n" only (strict — no bare-LF).
    const headers_end = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse
        return error.Incomplete;
    return parseInner(buf, headers_end);
}

fn parseInner(buf: []const u8, headers_end: usize) ParseError!Request {
    const block = buf[0..headers_end];
    var lines = LineIter{ .src = block };

    const request_line = lines.next() orelse return error.MalformedRequestLine;
    var req = try parseRequestLine(request_line);

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (req.header_count >= MAX_HEADERS) return error.TooManyHeaders;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.MalformedHeader;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (name.len == 0) return error.MalformedHeader;
        if (name.len > MAX_HEADER_NAME_LEN) return error.MalformedHeader;
        if (value.len > MAX_HEADER_VALUE_LEN) return error.MalformedHeader;

        // Reject header injection: values must not contain CR or LF
        for (value) |c| {
            if (c == '\r' or c == '\n') return error.MalformedHeader;
        }
        // Reject null bytes in names or values
        for (name) |c| {
            if (c == 0) return error.MalformedHeader;
        }
        for (value) |c| {
            if (c == 0) return error.MalformedHeader;
        }

        req.headers[req.header_count] = .{ .name = name, .value = value };
        req.header_count += 1;
    }

    req.body_offset = headers_end + 4; // "\r\n\r\n"
    return req;
}

fn parseRequestLine(line: []const u8) ParseError!Request {
    var it = std.mem.splitScalar(u8, line, ' ');
    const method = it.next() orelse return error.MalformedRequestLine;
    const target = it.next() orelse return error.MalformedRequestLine;
    const version = it.next() orelse return error.MalformedRequestLine;

    if (method.len == 0 or target.len == 0) return error.MalformedRequestLine;
    if (target.len > 8192) return error.UriTooLong;
    if (!std.mem.startsWith(u8, version, "HTTP/")) return error.MalformedRequestLine;
    if (it.next() != null) return error.MalformedRequestLine; // extra token

    return .{ .method = method, .target = target, .version = version };
}

/// Iterates lines split on '\n', trimming a trailing '\r'.
const LineIter = struct {
    src: []const u8,
    pos: usize = 0,

    fn next(self: *LineIter) ?[]const u8 {
        if (self.pos > self.src.len) return null;
        if (self.pos == self.src.len) {
            self.pos += 1;
            return self.src[self.src.len..];
        }
        const start = self.pos;
        const nl = std.mem.indexOfScalarPos(u8, self.src, start, '\n');
        if (nl) |i| {
            self.pos = i + 1;
            var line = self.src[start..i];
            if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
            return line;
        }
        self.pos = self.src.len + 1;
        var line = self.src[start..];
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        return line;
    }
};

// ── HTTP response parsing (for upstream keepalive framing) ──────────────────

/// Case-insensitive substring search.
fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

pub const BodyFraming = union(enum) {
    /// Body length is known from Content-Length.
    content_length: usize,
    /// Body uses chunked transfer-encoding.
    chunked,
    /// Body ends when the connection closes (HTTP/1.0 style or no length).
    until_close,
    /// No body (e.g. 204, 304, HEAD response, 1xx).
    none,
};

pub const Response = struct {
    version: []const u8,
    status: u16,
    /// Reason phrase from the status line (may be empty per RFC 7230 §3.1.2).
    /// Borrowed from the source buffer like the other slices on this struct.
    reason: []const u8 = "",
    headers: [MAX_HEADERS]Header = undefined,
    header_count: usize = 0,
    /// Offset in the source buffer where the body begins.
    body_offset: usize = 0,

    pub fn header(self: *const Response, name: []const u8) ?[]const u8 {
        for (self.headers[0..self.header_count]) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Determine how the response body is framed, per RFC 7230 §3.3.3.
    /// `request_was_head` and the status code affect whether a body exists.
    pub fn framing(self: *const Response, request_was_head: bool) BodyFraming {
        // Responses that never have a body.
        if (request_was_head) return .none;
        if (self.status >= 100 and self.status < 200) return .none; // 1xx
        if (self.status == 204 or self.status == 304) return .none;

        // Transfer-Encoding takes precedence over Content-Length.
        if (self.header("transfer-encoding")) |te| {
            if (containsIgnoreCase(te, "chunked")) return .chunked;
        }
        if (self.header("content-length")) |cl| {
            const n = std.fmt.parseInt(usize, std.mem.trim(u8, cl, " \t"), 10) catch
                return .until_close;
            return .{ .content_length = n };
        }
        return .until_close;
    }

    /// True if the upstream connection may be reused after this response
    /// (keep-alive). HTTP/1.1 defaults to keep-alive unless Connection: close.
    pub fn upstreamKeepAlive(self: *const Response) bool {
        if (self.header("connection")) |c| {
            const v = std.mem.trim(u8, c, " \t");
            if (std.ascii.eqlIgnoreCase(v, "close")) return false;
            if (std.ascii.eqlIgnoreCase(v, "keep-alive")) return true;
        }
        return std.mem.eql(u8, self.version, "HTTP/1.1");
    }
};

/// Parse an HTTP response head from `buf`. Returns error.Incomplete if the
/// header block has not fully arrived yet.
/// Strict mode: only accepts \r\n\r\n terminator.
pub fn parseResponse(buf: []const u8) ParseError!Response {
    const headers_end = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse
        return error.Incomplete;
    return parseResponseInner(buf, headers_end);
}

fn parseResponseInner(buf: []const u8, headers_end: usize) ParseError!Response {
    const block = buf[0..headers_end];
    var lines = LineIter{ .src = block };

    const status_line = lines.next() orelse return error.MalformedRequestLine;
    var resp = try parseStatusLine(status_line);

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (resp.header_count >= MAX_HEADERS) return error.TooManyHeaders;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.MalformedHeader;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (name.len == 0) return error.MalformedHeader;

        // Reject header injection: values must not contain CR or LF.
        // Upstream responses are attacker-influenced, so the same guards
        // applied to client requests must apply here.
        for (value) |c| {
            if (c == '\r' or c == '\n') return error.MalformedHeader;
        }
        // Reject null bytes in names or values.
        for (name) |c| {
            if (c == 0) return error.MalformedHeader;
        }
        for (value) |c| {
            if (c == 0) return error.MalformedHeader;
        }

        resp.headers[resp.header_count] = .{ .name = name, .value = value };
        resp.header_count += 1;
    }

    resp.body_offset = headers_end + 4; // "\r\n\r\n"
    return resp;
}

fn parseStatusLine(line: []const u8) ParseError!Response {
    var it = std.mem.splitScalar(u8, line, ' ');
    const version = it.next() orelse return error.MalformedRequestLine;
    const code_str = it.next() orelse return error.MalformedRequestLine;
    // The reason phrase is the rest of the line. RFC 7230 §3.1.2 allows it
    // to be empty; we capture it verbatim so the proxy can echo it back to
    // the client when rebuilding the response head.
    const reason = it.rest();

    if (!std.mem.startsWith(u8, version, "HTTP/")) return error.MalformedRequestLine;
    const status = std.fmt.parseInt(u16, code_str, 10) catch return error.MalformedRequestLine;

    return .{ .version = version, .status = status, .reason = reason };
}

// ── Tests ──────────────────────────────────────────────────────────────────

test "parse simple GET" {
    const raw = "GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n";
    const req = try parse(raw);
    try std.testing.expectEqualStrings("GET", req.method);
    try std.testing.expectEqualStrings("/api/users", req.target);
    try std.testing.expectEqualStrings("HTTP/1.1", req.version);
    try std.testing.expectEqual(@as(usize, 1), req.header_count);
    try std.testing.expectEqualStrings("example.com", req.header("host").?);
    try std.testing.expectEqual(raw.len, req.body_offset);
}

test "case-insensitive header lookup" {
    const raw = "GET / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n";
    const req = try parse(raw);
    try std.testing.expectEqualStrings("application/json", req.header("CONTENT-TYPE").?);
    try std.testing.expect(req.header("missing") == null);
}

test "content length and body offset" {
    const raw = "POST /submit HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
    const req = try parse(raw);
    try std.testing.expectEqual(@as(usize, 5), req.contentLength().?);
    try std.testing.expectEqualStrings("hello", raw[req.body_offset..]);
}

test "incomplete headers return Incomplete" {
    const raw = "GET / HTTP/1.1\r\nHost: x";
    try std.testing.expectError(error.Incomplete, parse(raw));
}

test "keep-alive defaults by version" {
    const r11 = try parse("GET / HTTP/1.1\r\n\r\n");
    try std.testing.expect(r11.keepAlive());

    const r10 = try parse("GET / HTTP/1.0\r\n\r\n");
    try std.testing.expect(!r10.keepAlive());

    const closed = try parse("GET / HTTP/1.1\r\nConnection: close\r\n\r\n");
    try std.testing.expect(!closed.keepAlive());
}

test "malformed request line errors" {
    try std.testing.expectError(error.MalformedRequestLine, parse("GET\r\n\r\n"));
}

test "multiple headers parsed" {
    const raw = "GET / HTTP/1.1\r\nHost: a\r\nAccept: */*\r\nX-Test: 1\r\n\r\n";
    const req = try parse(raw);
    try std.testing.expectEqual(@as(usize, 3), req.header_count);
    try std.testing.expectEqualStrings("*/*", req.header("accept").?);
}

test "parse response with content-length" {
    const raw = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    const resp = try parseResponse(raw);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("HTTP/1.1", resp.version);
    switch (resp.framing(false)) {
        .content_length => |n| try std.testing.expectEqual(@as(usize, 5), n),
        else => return error.WrongFraming,
    }
    try std.testing.expectEqualStrings("hello", raw[resp.body_offset..]);
}

test "parse response chunked framing" {
    const raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    const resp = try parseResponse(raw);
    try std.testing.expect(resp.framing(false) == .chunked);
}

test "204 and 304 have no body" {
    const r204 = try parseResponse("HTTP/1.1 204 No Content\r\n\r\n");
    try std.testing.expect(r204.framing(false) == .none);
    const r304 = try parseResponse("HTTP/1.1 304 Not Modified\r\n\r\n");
    try std.testing.expect(r304.framing(false) == .none);
}

test "HEAD response has no body even with content-length" {
    const resp = try parseResponse("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
    try std.testing.expect(resp.framing(true) == .none);
}

test "response without length frames until close" {
    const resp = try parseResponse("HTTP/1.0 200 OK\r\n\r\n");
    try std.testing.expect(resp.framing(false) == .until_close);
}

test "response keep-alive detection" {
    const r11 = try parseResponse("HTTP/1.1 200 OK\r\n\r\n");
    try std.testing.expect(r11.upstreamKeepAlive());

    const closed = try parseResponse("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
    try std.testing.expect(!closed.upstreamKeepAlive());

    const r10 = try parseResponse("HTTP/1.0 200 OK\r\n\r\n");
    try std.testing.expect(!r10.upstreamKeepAlive());

    const r10ka = try parseResponse("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\n");
    try std.testing.expect(r10ka.upstreamKeepAlive());
}

test "incomplete response returns Incomplete" {
    try std.testing.expectError(error.Incomplete, parseResponse("HTTP/1.1 200 OK\r\nServer: x"));
}
