//! Body size guard for SentryGate v2 (Phase 6).
//!
//! Enforces `max_body_size` per service. Checks Content-Length before reading
//! the body; for chunked bodies, counts bytes as they arrive and aborts if
//! the cap is breached. Returns 413 Request Entity Too Large on violation.

const std = @import("std");

pub const BodyGuardConfig = struct {
    /// Maximum allowed request body in bytes. 0 = unlimited.
    max_bytes: usize = 0,
};

/// Check the Content-Length header against the cap. Returns error.BodyTooLarge
/// if the declared body exceeds the limit.
pub fn checkContentLength(content_length: ?usize, max_bytes: usize) error{BodyTooLarge}!void {
    if (max_bytes == 0) return; // unlimited
    if (content_length) |cl| {
        if (cl > max_bytes) return error.BodyTooLarge;
    }
}

/// Parse a size string like "10MB", "512KB", "1GB" into bytes.
/// Accepts: B, KB, MB, GB (case-insensitive). No suffix = bytes.
pub fn parseSize(s: []const u8) ?usize {
    if (s.len == 0) return null;
    var end: usize = 0;
    while (end < s.len and ((s[end] >= '0' and s[end] <= '9') or s[end] == '_')) : (end += 1) {}
    if (end == 0) return null;

    // Parse numeric part (strip underscores).
    var num_buf: [32]u8 = undefined;
    var num_len: usize = 0;
    for (s[0..end]) |c| {
        if (c == '_') continue;
        if (num_len >= num_buf.len) return null;
        num_buf[num_len] = c;
        num_len += 1;
    }
    const num = std.fmt.parseInt(usize, num_buf[0..num_len], 10) catch return null;

    const suffix = std.mem.trim(u8, s[end..], " \t");
    if (suffix.len == 0 or std.ascii.eqlIgnoreCase(suffix, "b")) return num;
    if (std.ascii.eqlIgnoreCase(suffix, "kb")) return num * 1024;
    if (std.ascii.eqlIgnoreCase(suffix, "mb")) return num * 1024 * 1024;
    if (std.ascii.eqlIgnoreCase(suffix, "gb")) return num * 1024 * 1024 * 1024;
    return null;
}

// ── Tests ─────────────────────────────────────────────────────────────────

const testing = std.testing;

test "checkContentLength allows within limit" {
    try checkContentLength(100, 1024);
    try checkContentLength(null, 1024); // unknown length passes (checked during read)
    try checkContentLength(0, 1024);
}

test "checkContentLength rejects over limit" {
    try testing.expectError(error.BodyTooLarge, checkContentLength(2000, 1024));
}

test "checkContentLength unlimited passes anything" {
    try checkContentLength(999_999_999, 0);
}

test "parseSize basic values" {
    try testing.expectEqual(@as(?usize, 1024), parseSize("1024"));
    try testing.expectEqual(@as(?usize, 1024), parseSize("1KB"));
    try testing.expectEqual(@as(?usize, 10 * 1024 * 1024), parseSize("10MB"));
    try testing.expectEqual(@as(?usize, 1024 * 1024 * 1024), parseSize("1GB"));
    try testing.expectEqual(@as(?usize, 500), parseSize("500B"));
    try testing.expectEqual(@as(?usize, 100_000), parseSize("100_000"));
}

test "parseSize case insensitive" {
    try testing.expectEqual(@as(?usize, 5 * 1024 * 1024), parseSize("5mb"));
    try testing.expectEqual(@as(?usize, 5 * 1024 * 1024), parseSize("5Mb"));
}

test "parseSize invalid returns null" {
    try testing.expect(parseSize("") == null);
    try testing.expect(parseSize("abc") == null);
    try testing.expect(parseSize("10XB") == null);
}
