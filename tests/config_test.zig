//! Config parser tests. Spec requires 100% coverage of the config parser.

const std = @import("std");
const testing = std.testing;
const sentrygate = @import("sentrygate");
const loader = sentrygate.loader;
const types = sentrygate.types;

/// Helper: parse a TOML string into a GatewayConfig using the testing allocator.
fn parseStr(src: []const u8) !types.GatewayConfig {
    const arena = std.heap.ArenaAllocator.init(testing.allocator);
    return loader.parse(arena, src);
}

test "parses base section booleans" {
    var cfg = try parseStr(
        \\[base]
        \\logging = true
        \\default_rate_limit = false
        \\custom_rate_limit = true
    );
    defer cfg.deinit();

    try testing.expect(cfg.base.logging);
    try testing.expect(!cfg.base.default_rate_limit);
    try testing.expect(cfg.base.custom_rate_limit);
}

test "parses server section" {
    var cfg = try parseStr(
        \\[server]
        \\port = 8080
        \\name = "SentryGate-Test"
        \\ssl_enabled = false
        \\workers = 4
        \\http2 = true
        \\backlog = 1024
    );
    defer cfg.deinit();

    try testing.expectEqual(@as(u16, 8080), cfg.server.port);
    try testing.expectEqualStrings("SentryGate-Test", cfg.server.name);
    try testing.expect(!cfg.server.ssl_enabled);
    try testing.expectEqual(@as(u32, 4), cfg.server.workers);
    try testing.expect(cfg.server.http2);
    try testing.expectEqual(@as(u31, 1024), cfg.server.backlog);
}

test "parses a single service with all fields" {
    var cfg = try parseStr(
        \\[services.api]
        \\target        = "http://localhost:8000"
        \\strip_prefix  = true
        \\auth_required = true
        \\timeout_ms    = 3000
        \\rate_limit    = 120
        \\rate_window_s = 30
    );
    defer cfg.deinit();

    const svc = cfg.services.get("api").?;
    try testing.expectEqualStrings("http://localhost:8000", svc.target);
    try testing.expect(svc.strip_prefix);
    try testing.expect(svc.auth_required);
    try testing.expectEqual(@as(u32, 3000), svc.timeout_ms);
    try testing.expectEqual(@as(u32, 120), svc.rate_limit);
    try testing.expectEqual(@as(u32, 30), svc.rate_window_s);
}

test "service defaults apply when fields omitted" {
    var cfg = try parseStr(
        \\[services.root]
        \\target = "http://localhost:8000"
    );
    defer cfg.deinit();

    const svc = cfg.services.get("root").?;
    try testing.expect(!svc.strip_prefix);
    try testing.expect(!svc.auth_required);
    try testing.expectEqual(@as(u32, 5000), svc.timeout_ms);
    try testing.expectEqual(@as(u32, 60), svc.rate_limit);
    try testing.expectEqual(@as(u32, 60), svc.rate_window_s);
}

test "parses multiple services independently" {
    var cfg = try parseStr(
        \\[services.root]
        \\target = "http://localhost:8000"
        \\rate_limit = 60
        \\
        \\[services.api]
        \\target = "http://localhost:9000"
        \\strip_prefix = true
        \\rate_limit = 120
    );
    defer cfg.deinit();

    try testing.expectEqual(@as(usize, 2), cfg.services.count());
    try testing.expectEqualStrings("http://localhost:8000", cfg.services.get("root").?.target);
    try testing.expectEqualStrings("http://localhost:9000", cfg.services.get("api").?.target);
    try testing.expect(cfg.services.get("api").?.strip_prefix);
    try testing.expect(!cfg.services.get("root").?.strip_prefix);
}

test "full v1-style config parses" {
    var cfg = try parseStr(
        \\[base]
        \\logging = true
        \\default_rate_limit = true
        \\custom_rate_limit = false
        \\
        \\[server]
        \\port = 80
        \\name = "SentryGate-Lagos-Instance"
        \\ssl_enabled = false
        \\
        \\[services.root]
        \\target        = "http://localhost:8000"
        \\strip_prefix  = false
        \\auth_required = false
        \\timeout_ms    = 5000
        \\rate_limit    = 60
        \\
        \\[services.api]
        \\target        = "http://localhost:8000"
        \\strip_prefix  = true
        \\auth_required = true
    );
    defer cfg.deinit();

    try testing.expectEqual(@as(u16, 80), cfg.server.port);
    try testing.expectEqualStrings("SentryGate-Lagos-Instance", cfg.server.name);
    try testing.expectEqual(@as(usize, 2), cfg.services.count());
    try testing.expect(cfg.services.get("api").?.auth_required);
}

test "comments and blank lines are ignored" {
    var cfg = try parseStr(
        \\# this is a comment
        \\[server]
        \\port = 80   # inline comment after value
        \\
        \\# another comment
        \\name = "Gate" # trailing
    );
    defer cfg.deinit();

    try testing.expectEqual(@as(u16, 80), cfg.server.port);
    try testing.expectEqualStrings("Gate", cfg.server.name);
}

test "hash inside quoted string is not treated as comment" {
    var cfg = try parseStr(
        \\[server]
        \\name = "Gate#1"
    );
    defer cfg.deinit();

    try testing.expectEqualStrings("Gate#1", cfg.server.name);
}

test "integer with underscores" {
    var cfg = try parseStr(
        \\[services.api]
        \\target = "http://x:1"
        \\rate_limit = 100_000
    );
    defer cfg.deinit();

    try testing.expectEqual(@as(u32, 100_000), cfg.services.get("api").?.rate_limit);
}

test "unknown keys and sections are ignored" {
    var cfg = try parseStr(
        \\[base]
        \\logging = true
        \\some_future_key = "value"
        \\
        \\[unknown_section]
        \\foo = 42
        \\
        \\[services.api]
        \\target = "http://x:1"
        \\future_field = true
    );
    defer cfg.deinit();

    try testing.expect(cfg.base.logging);
    try testing.expectEqual(@as(usize, 1), cfg.services.count());
}

test "single quoted literal string" {
    var cfg = try parseStr(
        \\[server]
        \\name = 'literal\nstring'
    );
    defer cfg.deinit();

    // Literal strings do not process escapes.
    try testing.expectEqualStrings("literal\\nstring", cfg.server.name);
}

test "double quoted string processes escapes" {
    var cfg = try parseStr(
        \\[server]
        \\name = "line1\tcol2"
    );
    defer cfg.deinit();

    try testing.expectEqualStrings("line1\tcol2", cfg.server.name);
}

// ── Error cases ────────────────────────────────────────────────────────────

test "malformed table header errors" {
    try testing.expectError(error.InvalidSyntax, parseStr("[server"));
}

test "empty table header errors" {
    try testing.expectError(error.InvalidSyntax, parseStr("[]"));
}

test "missing equals errors" {
    try testing.expectError(error.InvalidSyntax, parseStr(
        \\[server]
        \\port 80
    ));
}

test "bool field given string errors" {
    try testing.expectError(error.InvalidValue, parseStr(
        \\[base]
        \\logging = "yes"
    ));
}

test "unterminated string errors" {
    try testing.expectError(error.InvalidValue, parseStr(
        \\[server]
        \\name = "unterminated
    ));
}

test "port out of u16 range errors" {
    try testing.expectError(error.InvalidValue, parseStr(
        \\[server]
        \\port = 70000
    ));
}

// ── Validation ─────────────────────────────────────────────────────────────

test "validate accepts a good config" {
    var cfg = try parseStr(
        \\[server]
        \\port = 80
        \\[services.api]
        \\target = "http://localhost:8000"
    );
    defer cfg.deinit();

    const err = try loader.validate(&cfg);
    try testing.expect(err == null);
}

test "validate rejects port 0" {
    var cfg = try parseStr(
        \\[server]
        \\port = 0
        \\[services.api]
        \\target = "http://localhost:8000"
    );
    defer cfg.deinit();

    const err = try loader.validate(&cfg);
    try testing.expect(err != null);
}

test "validate rejects no services" {
    var cfg = try parseStr(
        \\[server]
        \\port = 80
    );
    defer cfg.deinit();

    const err = try loader.validate(&cfg);
    try testing.expect(err != null);
}

test "validate rejects service with no target" {
    var cfg = try parseStr(
        \\[server]
        \\port = 80
        \\[services.api]
        \\rate_limit = 60
    );
    defer cfg.deinit();

    const err = try loader.validate(&cfg);
    try testing.expect(err != null);
}

test "validate rejects invalid target URL" {
    var cfg = try parseStr(
        \\[server]
        \\port = 80
        \\[services.api]
        \\target = "ftp://nope"
    );
    defer cfg.deinit();

    const err = try loader.validate(&cfg);
    try testing.expect(err != null);
}
