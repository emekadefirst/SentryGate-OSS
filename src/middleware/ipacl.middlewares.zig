//! IP allowlist/denylist with CIDR matching for SentryGate v2 (Phase 7).
//!
//! Supports IPv4 CIDR notation (e.g. "10.0.0.0/8", "192.168.1.0/24").
//! Used for both global deny lists and per-service allow lists.
//!
//! Check order: deny first, then allow. If a deny list is configured and the
//! IP matches, the request is rejected (403). If an allow list is configured
//! and the IP does NOT match, the request is rejected. If neither is
//! configured, all IPs are allowed.

const std = @import("std");

pub const Ipv4Cidr = struct {
    /// Network address in host byte order.
    network: u32,
    /// Number of significant bits (0–32).
    prefix_len: u6,
    /// Precomputed mask: e.g. /24 → 0xFFFFFF00.
    mask: u32,

    pub fn parse(s: []const u8) ?Ipv4Cidr {
        const slash = std.mem.indexOfScalar(u8, s, '/');
        const ip_str = if (slash) |i| s[0..i] else s;
        const prefix_str = if (slash) |i| s[i + 1 ..] else "32";

        const ip = parseIpv4(ip_str) orelse return null;
        const prefix_len: u6 = std.fmt.parseInt(u6, prefix_str, 10) catch return null;
        if (prefix_len > 32) return null;
        const mask: u32 = if (prefix_len == 0) 0 else ~(@as(u32, 0)) << @intCast(32 - @as(u7, prefix_len));

        return .{
            .network = ip & mask,
            .prefix_len = prefix_len,
            .mask = mask,
        };
    }

    pub fn contains(self: Ipv4Cidr, ip: u32) bool {
        return (ip & self.mask) == self.network;
    }
};

/// Parse a dotted-decimal IPv4 address into a u32 (host byte order).
pub fn parseIpv4(s: []const u8) ?u32 {
    var result: u32 = 0;
    var octet_count: u8 = 0;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |part| {
        if (octet_count >= 4) return null;
        const octet = std.fmt.parseInt(u8, part, 10) catch return null;
        result = (result << 8) | @as(u32, octet);
        octet_count += 1;
    }
    if (octet_count != 4) return null;
    return result;
}

/// Check an IP string against a list of CIDR rules. Returns true if the IP
/// matches any rule in the list.
pub fn matchesAny(ip_str: []const u8, cidrs: []const Ipv4Cidr) bool {
    const ip = parseIpv4(ip_str) orelse return false;
    for (cidrs) |cidr| {
        if (cidr.contains(ip)) return true;
    }
    return false;
}

/// Parse a slice of CIDR strings into a slice of Ipv4Cidr.
/// Skips invalid entries silently.
pub fn parseCidrList(alloc: std.mem.Allocator, strings: []const []const u8) ![]Ipv4Cidr {
    var list: std.ArrayListUnmanaged(Ipv4Cidr) = .empty;
    for (strings) |s| {
        if (Ipv4Cidr.parse(s)) |cidr| {
            try list.append(alloc, cidr);
        }
    }
    return list.toOwnedSlice(alloc);
}

// ── Tests ─────────────────────────────────────────────────────────────────

const testing = std.testing;

test "parseIpv4 valid" {
    try testing.expectEqual(@as(?u32, 0x0A000001), parseIpv4("10.0.0.1"));
    try testing.expectEqual(@as(?u32, 0xC0A80001), parseIpv4("192.168.0.1"));
    try testing.expectEqual(@as(?u32, 0xFFFFFFFF), parseIpv4("255.255.255.255"));
    try testing.expectEqual(@as(?u32, 0x00000000), parseIpv4("0.0.0.0"));
}

test "parseIpv4 invalid" {
    try testing.expect(parseIpv4("256.0.0.1") == null);
    try testing.expect(parseIpv4("10.0.0") == null);
    try testing.expect(parseIpv4("") == null);
    try testing.expect(parseIpv4("abc") == null);
}

test "Ipv4Cidr parse and contains" {
    const cidr = Ipv4Cidr.parse("10.0.0.0/8").?;
    try testing.expect(cidr.contains(parseIpv4("10.0.0.1").?));
    try testing.expect(cidr.contains(parseIpv4("10.255.255.255").?));
    try testing.expect(!cidr.contains(parseIpv4("11.0.0.1").?));
}

test "Ipv4Cidr /32 matches exactly one IP" {
    const cidr = Ipv4Cidr.parse("192.168.1.100/32").?;
    try testing.expect(cidr.contains(parseIpv4("192.168.1.100").?));
    try testing.expect(!cidr.contains(parseIpv4("192.168.1.101").?));
}

test "Ipv4Cidr /0 matches everything" {
    const cidr = Ipv4Cidr.parse("0.0.0.0/0").?;
    try testing.expect(cidr.contains(parseIpv4("1.2.3.4").?));
    try testing.expect(cidr.contains(parseIpv4("255.255.255.255").?));
}

test "matchesAny checks against list" {
    const cidrs = [_]Ipv4Cidr{
        Ipv4Cidr.parse("10.0.0.0/8").?,
        Ipv4Cidr.parse("192.168.0.0/16").?,
    };
    try testing.expect(matchesAny("10.0.0.5", &cidrs));
    try testing.expect(matchesAny("192.168.1.1", &cidrs));
    try testing.expect(!matchesAny("8.8.8.8", &cidrs));
    try testing.expect(!matchesAny("invalid", &cidrs));
}
