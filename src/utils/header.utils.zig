//! Header utility functions for SentryGate v2 (Phase 8).
//!
//! Provides:
//!   - Environment variable interpolation in header values: ${VAR_NAME}
//!   - Header redaction for sensitive fields in logs
//!   - Static header injection from config

const std = @import("std");

/// A name-value pair representing a header to inject into upstream requests.
pub const InjectedHeader = struct {
    name: []const u8,
    value: []const u8,
};

/// Interpolate `${VAR_NAME}` patterns in a header value string, reading from
/// the process environment. Returns the interpolated string (allocated from
/// `alloc`). If a var is not found, it's replaced with an empty string.
///
/// Example: "${API_KEY}" → "sk_live_abc123" (if API_KEY is set)
pub fn interpolateEnv(alloc: std.mem.Allocator, template: []const u8, env_map: anytype) ![]const u8 {
    if (std.mem.indexOf(u8, template, "${") == null) {
        return alloc.dupe(u8, template);
    }

    var result: std.ArrayListUnmanaged(u8) = .empty;
    var i: usize = 0;
    while (i < template.len) {
        if (i + 1 < template.len and template[i] == '$' and template[i + 1] == '{') {
            const close = std.mem.indexOfScalarPos(u8, template, i + 2, '}') orelse {
                try result.append(alloc, template[i]);
                i += 1;
                continue;
            };
            const var_name = template[i + 2 .. close];
            const value = env_map.get(var_name) orelse "";
            try result.appendSlice(alloc, value);
            i = close + 1;
        } else {
            try result.append(alloc, template[i]);
            i += 1;
        }
    }
    return result.toOwnedSlice(alloc);
}

/// Sensitive header names (case-insensitive). These are redacted in log output.
const sensitive_names = [_][]const u8{
    "authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
};

/// Returns true if the given header name is sensitive and should be redacted
/// in logs (DEV.md §A2: values never logged for key/secret/token/auth headers).
pub fn isSensitive(name: []const u8) bool {
    for (sensitive_names) |s| {
        if (std.ascii.eqlIgnoreCase(name, s)) return true;
    }
    // Also match any name containing "secret", "key", "token", "auth".
    const lower_keywords = [_][]const u8{ "secret", "key", "token", "auth" };
    for (lower_keywords) |kw| {
        if (containsIgnoreCase(name, kw)) return true;
    }
    return false;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

// ── Tests ─────────────────────────────────────────────────────────────────

const testing = std.testing;

test "interpolateEnv with no vars" {
    const NoVars = struct {
        pub fn get(_: @This(), _: []const u8) ?[]const u8 {
            return null;
        }
    };
    const result = try interpolateEnv(testing.allocator, "plain value", NoVars{});
    defer testing.allocator.free(result);
    try testing.expectEqualStrings("plain value", result);
}

test "interpolateEnv replaces known var" {
    const FakeEnv = struct {
        pub fn get(_: @This(), key: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, key, "API_KEY")) return "sk_live_123";
            return null;
        }
    };
    const result = try interpolateEnv(testing.allocator, "Bearer ${API_KEY}", FakeEnv{});
    defer testing.allocator.free(result);
    try testing.expectEqualStrings("Bearer sk_live_123", result);
}

test "interpolateEnv missing var becomes empty" {
    const FakeEnv = struct {
        pub fn get(_: @This(), _: []const u8) ?[]const u8 {
            return null;
        }
    };
    const result = try interpolateEnv(testing.allocator, "key=${MISSING}", FakeEnv{});
    defer testing.allocator.free(result);
    try testing.expectEqualStrings("key=", result);
}

test "isSensitive detects sensitive headers" {
    try testing.expect(isSensitive("Authorization"));
    try testing.expect(isSensitive("x-api-key"));
    try testing.expect(isSensitive("X-Auth-Token"));
    try testing.expect(isSensitive("My-Secret-Header"));
    try testing.expect(!isSensitive("Content-Type"));
    try testing.expect(!isSensitive("Accept"));
    try testing.expect(!isSensitive("Host"));
}
