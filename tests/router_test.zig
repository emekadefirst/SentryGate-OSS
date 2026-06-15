//! Router tests — longest-prefix matching and prefix stripping.

const std = @import("std");
const testing = std.testing;
const sentrygate = @import("sentrygate");
const loader = sentrygate.loader;
const router_mod = sentrygate.router;
const types = sentrygate.types;

const Router = router_mod.Router;

fn parseStr(src: []const u8) !types.GatewayConfig {
    const arena = std.heap.ArenaAllocator.init(testing.allocator);
    return loader.parse(arena, src);
}

test "root service is the catch-all" {
    var cfg = try parseStr(
        \\[services.root]
        \\target = "http://localhost:8000"
    );
    defer cfg.deinit();

    var r = try Router.init(testing.allocator, &cfg);
    defer r.deinit();

    const m = r.match("/anything/here").?;
    try testing.expectEqualStrings("root", m.service.name);
    try testing.expectEqualStrings("/", m.prefix);
    // root does not strip, so stripped path equals the input path.
    try testing.expectEqualStrings("/anything/here", m.stripped_path);
}

test "named service matches its prefix" {
    var cfg = try parseStr(
        \\[services.api]
        \\target = "http://localhost:9000"
    );
    defer cfg.deinit();

    var r = try Router.init(testing.allocator, &cfg);
    defer r.deinit();

    const m = r.match("/api/v1/users").?;
    try testing.expectEqualStrings("api", m.service.name);
    try testing.expectEqualStrings("/api", m.prefix);
    try testing.expectEqualStrings("/v1/users", m.stripped_path);
}

test "longest prefix wins over root" {
    var cfg = try parseStr(
        \\[services.root]
        \\target = "http://localhost:8000"
        \\[services.api]
        \\target = "http://localhost:9000"
    );
    defer cfg.deinit();

    var r = try Router.init(testing.allocator, &cfg);
    defer r.deinit();

    try testing.expectEqualStrings("api", r.match("/api/x").?.service.name);
    try testing.expectEqualStrings("root", r.match("/other").?.service.name);
}

test "prefix must match at segment boundary" {
    var cfg = try parseStr(
        \\[services.api]
        \\target = "http://localhost:9000"
    );
    defer cfg.deinit();

    var r = try Router.init(testing.allocator, &cfg);
    defer r.deinit();

    // "/apiv2" should NOT match "/api".
    try testing.expect(r.match("/apiv2") == null);
    // exact "/api" matches.
    try testing.expectEqualStrings("api", r.match("/api").?.service.name);
}

test "exact prefix match strips to root path" {
    var cfg = try parseStr(
        \\[services.api]
        \\target = "http://localhost:9000"
    );
    defer cfg.deinit();

    var r = try Router.init(testing.allocator, &cfg);
    defer r.deinit();

    const m = r.match("/api").?;
    try testing.expectEqualStrings("/", m.stripped_path);
}

test "query string is ignored during matching" {
    var cfg = try parseStr(
        \\[services.api]
        \\target = "http://localhost:9000"
    );
    defer cfg.deinit();

    var r = try Router.init(testing.allocator, &cfg);
    defer r.deinit();

    const m = r.match("/api/search?q=hello").?;
    try testing.expectEqualStrings("api", m.service.name);
    try testing.expectEqualStrings("/search", m.stripped_path);
}

test "no match without root returns null" {
    var cfg = try parseStr(
        \\[services.api]
        \\target = "http://localhost:9000"
    );
    defer cfg.deinit();

    var r = try Router.init(testing.allocator, &cfg);
    defer r.deinit();

    try testing.expect(r.match("/nothing") == null);
}
