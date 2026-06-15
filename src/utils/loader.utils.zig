//! TOML config loader for SentryGate v2.
//!
//! This is a focused, dependency-free TOML parser covering the subset used by
//! `sentrygate.toml`:
//!   - `[section]` and `[section.subsection]` table headers
//!   - `key = value` pairs where value is a string ("..."), bool, or integer
//!   - `#` line comments and blank lines
//!
//! It is NOT a full TOML implementation (no arrays, inline tables, multiline
//! strings, or datetimes yet — those arrive with later v2 features). Unknown
//! keys are ignored so that v1 configs and forward-compatible fields don't
//! break startup. Malformed syntax produces a clear error.

const std = @import("std");
const types = @import("../core/types.core.zig");

const GatewayConfig = types.GatewayConfig;
const ServiceConfig = types.ServiceConfig;
const RateLimitMode = types.RateLimitMode;

pub const LoadError = error{
    FileTooLarge,
    InvalidSyntax,
    InvalidValue,
    DuplicateService,
} || std.mem.Allocator.Error;

/// A single parsed value, still in string form, tagged by its TOML type.
const Value = union(enum) {
    string: []const u8,
    boolean: bool,
    integer: i64,
};

const MAX_CONFIG_BYTES = 1 << 20; // 1 MB is plenty for a gateway config

/// Load and parse a config file from disk.
/// The returned config owns all its memory via an internal arena; call
/// `config.deinit()` to release it.
pub fn loadFile(io: std.Io, gpa: std.mem.Allocator, path: []const u8) !GatewayConfig {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const source = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        a,
        std.Io.Limit.limited(MAX_CONFIG_BYTES),
    );

    return parse(arena, source);
}

/// Parse config from an in-memory TOML source string.
/// Takes ownership of `arena` (moved into the returned config).
pub fn parse(arena: std.heap.ArenaAllocator, source: []const u8) LoadError!GatewayConfig {
    var cfg = GatewayConfig{ .arena = arena };
    errdefer cfg.arena.deinit();
    const a = cfg.arena.allocator();

    // Current table context: e.g. "base", "server", "services", "services.api".
    var current_section: []const u8 = "";
    // When inside a `[services.X]` table, this names X.
    var current_service: ?[]const u8 = null;

    var line_iter = std.mem.splitScalar(u8, source, '\n');
    var line_no: usize = 0;

    while (line_iter.next()) |raw_line| {
        line_no += 1;
        const line = stripComment(std.mem.trim(u8, raw_line, " \t\r"));
        if (line.len == 0) continue;

        if (line[0] == '[') {
            // Table header.
            if (line[line.len - 1] != ']') return error.InvalidSyntax;
            const header = std.mem.trim(u8, line[1 .. line.len - 1], " \t");
            if (header.len == 0) return error.InvalidSyntax;

            current_section = try a.dupe(u8, header);
            current_service = null;

            if (std.mem.startsWith(u8, header, "services.")) {
                const svc_name = header["services.".len..];
                if (svc_name.len == 0) return error.InvalidSyntax;
                const owned_name = try a.dupe(u8, svc_name);
                current_service = owned_name;
                try ensureService(a, &cfg, owned_name);
            }
            continue;
        }

        // key = value
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidSyntax;
        const key = std.mem.trim(u8, line[0..eq], " \t");
        const val_str = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (key.len == 0 or val_str.len == 0) return error.InvalidSyntax;

        const value = try parseValue(a, val_str);
        try applyKey(a, &cfg, current_section, current_service, key, value);
    }

    return cfg;
}

/// Make sure a service entry exists in the map, creating a default one if not.
fn ensureService(a: std.mem.Allocator, cfg: *GatewayConfig, name: []const u8) LoadError!void {
    if (cfg.services.contains(name)) return;
    const svc = ServiceConfig{ .name = name, .target = "" };
    try cfg.services.put(a, name, svc);
}

/// Route a parsed key/value into the right config field based on the current
/// table context. Unknown keys/sections are ignored (forward compatibility).
fn applyKey(
    a: std.mem.Allocator,
    cfg: *GatewayConfig,
    section: []const u8,
    service: ?[]const u8,
    key: []const u8,
    value: Value,
) LoadError!void {
    if (service) |svc_name| {
        const entry = cfg.services.getPtr(svc_name) orelse return;
        try applyServiceKey(a, entry, key, value);
        return;
    }

    if (std.mem.eql(u8, section, "base")) {
        if (std.mem.eql(u8, key, "logging")) {
            cfg.base.logging = try asBool(value);
        } else if (std.mem.eql(u8, key, "rate_limit_mode")) {
            cfg.base.rate_limit_mode = try asRateLimitMode(value);
        }
    } else if (std.mem.eql(u8, section, "server")) {
        if (std.mem.eql(u8, key, "port")) {
            cfg.server.port = try asU16(value);
        } else if (std.mem.eql(u8, key, "name")) {
            cfg.server.name = try asString(a, value);
        } else if (std.mem.eql(u8, key, "ssl_enabled")) {
            cfg.server.ssl_enabled = try asBool(value);
        } else if (std.mem.eql(u8, key, "cert_path") or std.mem.eql(u8, key, "tls_cert")) {
            cfg.server.cert_path = try asString(a, value);
        } else if (std.mem.eql(u8, key, "key_path") or std.mem.eql(u8, key, "tls_key")) {
            cfg.server.key_path = try asString(a, value);
        } else if (std.mem.eql(u8, key, "workers")) {
            cfg.server.workers = try asU32(value);
        } else if (std.mem.eql(u8, key, "http2")) {
            cfg.server.http2 = try asBool(value);
        } else if (std.mem.eql(u8, key, "backlog")) {
            cfg.server.backlog = @intCast(try asU32(value));
        } else if (std.mem.eql(u8, key, "trusted_proxies")) {
            cfg.server.trusted_proxies = try asString(a, value);
        } else if (std.mem.eql(u8, key, "http_redirect_port")) {
            cfg.server.http_redirect_port = try asU16(value);
        }
    } else if (std.mem.eql(u8, section, "auth")) {
        if (std.mem.eql(u8, key, "secret")) {
            cfg.auth.secret = try asString(a, value);
        }
    } else if (std.mem.eql(u8, section, "admin")) {
        if (std.mem.eql(u8, key, "token")) {
            cfg.admin.token = try asString(a, value);
        } else if (std.mem.eql(u8, key, "allowed_cidrs")) {
            cfg.admin.allowed_cidrs = try asString(a, value);
        }
    } else if (std.mem.eql(u8, section, "monitoring")) {
        if (std.mem.eql(u8, key, "allowed_cidrs")) {
            cfg.monitoring.allowed_cidrs = try asString(a, value);
        }
    } else if (std.mem.eql(u8, section, "logging")) {
        if (std.mem.eql(u8, key, "path")) {
            cfg.logging.path = try asString(a, value);
        }
    }
    // Unknown sections are silently ignored.
}

fn applyServiceKey(
    a: std.mem.Allocator,
    svc: *ServiceConfig,
    key: []const u8,
    value: Value,
) LoadError!void {
    if (std.mem.eql(u8, key, "target")) {
        svc.target = try asString(a, value);
    } else if (std.mem.eql(u8, key, "strip_prefix")) {
        svc.strip_prefix = try asBool(value);
    } else if (std.mem.eql(u8, key, "auth_required")) {
        svc.auth_required = try asBool(value);
    } else if (std.mem.eql(u8, key, "timeout_ms")) {
        svc.timeout_ms = try asU32(value);
    } else if (std.mem.eql(u8, key, "rate_limit")) {
        svc.rate_limit = try asU32(value);
    } else if (std.mem.eql(u8, key, "rate_window_ms")) {
        svc.rate_window_ms = try asU32(value);
    } else if (std.mem.eql(u8, key, "max_body_bytes")) {
        svc.max_body_bytes = @intCast(try asU32(value));
    } else if (std.mem.eql(u8, key, "max_body_size")) {
        // Accept human-friendly size strings like "10MB"
        const size_str = switch (value) {
            .string => |s| s,
            .integer => |i| {
                svc.max_body_bytes = if (i < 0) 0 else @intCast(i);
                return;
            },
            else => return error.InvalidValue,
        };
        const bodyguard = @import("../middleware/bodyguard.middlewares.zig");
        svc.max_body_bytes = bodyguard.parseSize(size_str) orelse return error.InvalidValue;
    }
    // Unknown service keys are silently ignored.
}

// ── Value parsing ────────────────────────────────────────────────────────

fn parseValue(a: std.mem.Allocator, raw: []const u8) LoadError!Value {
    if (raw.len >= 2 and (raw[0] == '"' or raw[0] == '\'')) {
        const quote = raw[0];
        if (raw[raw.len - 1] != quote) return error.InvalidValue;
        const inner = raw[1 .. raw.len - 1];
        return .{ .string = try unescape(a, inner, quote == '"') };
    }
    if (std.mem.eql(u8, raw, "true")) return .{ .boolean = true };
    if (std.mem.eql(u8, raw, "false")) return .{ .boolean = false };

    // Integer (allow underscores as TOML permits, e.g. 100_000).
    const int_val = parseTomlInt(raw) catch return error.InvalidValue;
    return .{ .integer = int_val };
}

fn parseTomlInt(raw: []const u8) !i64 {
    var buf: [32]u8 = undefined;
    var len: usize = 0;
    for (raw) |c| {
        if (c == '_') continue;
        if (len >= buf.len) return error.Overflow;
        buf[len] = c;
        len += 1;
    }
    return std.fmt.parseInt(i64, buf[0..len], 10);
}

/// Handle basic escape sequences in double-quoted strings.
/// Single-quoted (literal) strings are returned verbatim.
fn unescape(a: std.mem.Allocator, s: []const u8, allow_escapes: bool) LoadError![]const u8 {
    if (!allow_escapes or std.mem.indexOfScalar(u8, s, '\\') == null) {
        return a.dupe(u8, s);
    }
    var out = try std.ArrayList(u8).initCapacity(a, s.len);
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '\\' and i + 1 < s.len) {
            i += 1;
            const e: u8 = switch (s[i]) {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                '"' => '"',
                '\\' => '\\',
                else => s[i],
            };
            try out.append(a, e);
        } else {
            try out.append(a, s[i]);
        }
    }
    return out.items;
}

// ── Value coercion helpers ─────────────────────────────────────────────────

fn asBool(v: Value) LoadError!bool {
    return switch (v) {
        .boolean => |b| b,
        else => error.InvalidValue,
    };
}

fn asString(a: std.mem.Allocator, v: Value) LoadError![]const u8 {
    return switch (v) {
        .string => |s| try a.dupe(u8, s),
        else => error.InvalidValue,
    };
}

fn asU32(v: Value) LoadError!u32 {
    return switch (v) {
        .integer => |i| if (i < 0 or i > std.math.maxInt(u32)) error.InvalidValue else @intCast(i),
        else => error.InvalidValue,
    };
}

fn asU16(v: Value) LoadError!u16 {
    return switch (v) {
        .integer => |i| if (i < 0 or i > std.math.maxInt(u16)) error.InvalidValue else @intCast(i),
        else => error.InvalidValue,
    };
}

/// Parse `"default" | "custom" | "disabled"` from a TOML string into the
/// RateLimitMode enum. Anything else is a config error.
fn asRateLimitMode(v: Value) LoadError!RateLimitMode {
    const s = switch (v) {
        .string => |str| str,
        else => return error.InvalidValue,
    };
    if (std.mem.eql(u8, s, "default")) return .default;
    if (std.mem.eql(u8, s, "custom")) return .custom;
    if (std.mem.eql(u8, s, "disabled")) return .disabled;
    return error.InvalidValue;
}

/// Strip a trailing `#` comment that is not inside a quoted string.
fn stripComment(line: []const u8) []const u8 {
    var in_single = false;
    var in_double = false;
    for (line, 0..) |c, i| {
        switch (c) {
            '\'' => if (!in_double) {
                in_single = !in_single;
            },
            '"' => if (!in_single) {
                in_double = !in_double;
            },
            '#' => if (!in_single and !in_double) {
                return std.mem.trim(u8, line[0..i], " \t");
            },
            else => {},
        }
    }
    return line;
}

// ── Validation ──────────────────────────────────────────────────────────

pub const ValidationError = struct {
    msg: []const u8,
};

/// Validate a parsed config. Returns null if valid, or a human-readable error
/// message (owned by the config arena) describing the first problem found.
///
/// Rules enforced:
///   - server.port must be non-zero
///   - at least one service must be defined
///   - every service must have a non-empty, parseable target URL
///   - auth.secret must be at least 32 bytes for HS256 (RFC 7518 §3.2)
///   - admin.token must be at least 32 chars if set
///   - no service target may use https:// (TLS not yet supported)
pub fn validate(cfg: *GatewayConfig) !?[]const u8 {
    const a = cfg.arena.allocator();

    if (cfg.server.port == 0) {
        return try a.dupe(u8, "server.port must not be 0");
    }

    if (cfg.services.count() == 0) {
        return try a.dupe(u8, "no services defined: at least one [services.X] block is required");
    }

    // C2: JWT HS256 requires a secret of at least 256 bits (32 bytes) per RFC 7518 §3.2
    const MIN_SECRET_LEN = 32;
    if (cfg.auth.secret.len > 0 and cfg.auth.secret.len < MIN_SECRET_LEN) {
        return try std.fmt.allocPrint(
            a,
            "auth.secret is {d} bytes — minimum is {d} bytes for HS256 (RFC 7518 S3.2). " ++
                "Generate one with: openssl rand -hex 32",
            .{ cfg.auth.secret.len, MIN_SECRET_LEN },
        );
    }

    // C1: admin token minimum length enforcement
    if (cfg.admin.token.len > 0 and cfg.admin.token.len < MIN_SECRET_LEN) {
        return try a.dupe(u8, "admin.token must be at least 32 characters");
    }

    var it = cfg.services.iterator();
    while (it.next()) |entry| {
        const svc = entry.value_ptr;
        if (svc.target.len == 0) {
            return try std.fmt.allocPrint(a, "service '{s}' is missing a target", .{svc.name});
        }
        const url = types.TargetUrl.parse(svc.target) catch {
            return try std.fmt.allocPrint(
                a,
                "service '{s}' has an invalid target URL: '{s}'",
                .{ svc.name, svc.target },
            );
        };
        // H3: TLS targets are not yet supported — fail at config time, not runtime
        if (url.tls) {
            return try std.fmt.allocPrint(
                a,
                "service '{s}' target uses https:// but TLS upstream support " ++
                    "is not yet implemented. Use http:// and terminate TLS at the " ++
                    "upstream or use a TLS-capable sidecar.",
                .{svc.name},
            );
        }
    }

    return null;
}
