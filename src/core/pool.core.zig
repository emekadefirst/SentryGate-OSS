//! Upstream connection pool for SentryGate v2 (Phase 3).
//!
//! Keeps idle keepalive connections per upstream "host:port" key so repeated
//! requests to the same service reuse a TCP connection instead of paying a
//! fresh connect()/handshake each time (DEV.md §4.8).
//!
//! Phase 3 implementation: a mutex-guarded map of free-lists. The lock is only
//! taken briefly to check out / return a connection — never held during I/O.
//! Bounded per-key so a busy upstream can't accumulate unlimited sockets.

const std = @import("std");
const net = std.Io.net;

pub const PooledConn = struct {
    stream: net.Stream,
    /// Monotonic-ish timestamp (ms) when this conn was returned to the pool,
    /// used to expire connections idle longer than `max_idle_ms`.
    idle_since_ms: i64,
};

pub const PoolConfig = struct {
    /// Max idle connections retained per upstream key.
    max_idle_per_host: usize = 32,
    /// Drop idle connections older than this when checking out.
    max_idle_ms: i64 = 60_000,
};

pub const ConnectionPool = struct {
    /// "host:port" -> stack of idle connections.
    map: std.StringHashMapUnmanaged(std.ArrayListUnmanaged(PooledConn)) = .{},
    mutex: std.Io.Mutex = .init,
    cfg: PoolConfig,
    gpa: std.mem.Allocator,
    io: std.Io,

    pub fn init(io: std.Io, gpa: std.mem.Allocator, cfg: PoolConfig) ConnectionPool {
        return .{ .cfg = cfg, .gpa = gpa, .io = io };
    }

    pub fn deinit(self: *ConnectionPool) void {
        var it = self.map.iterator();
        while (it.next()) |entry| {
            for (entry.value_ptr.items) |c| c.stream.close(self.io);
            entry.value_ptr.deinit(self.gpa);
            self.gpa.free(entry.key_ptr.*);
        }
        self.map.deinit(self.gpa);
    }

    /// Check out an idle connection for `key` ("host:port"), or null if none is
    /// available (caller should dial a fresh one). Expired connections are
    /// closed and skipped.
    pub fn checkout(self: *ConnectionPool, key: []const u8, now_ms: i64) ?net.Stream {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const list = self.map.getPtr(key) orelse return null;
        while (list.pop()) |conn| {
            if (now_ms - conn.idle_since_ms > self.cfg.max_idle_ms) {
                conn.stream.close(self.io);
                continue;
            }
            return conn.stream;
        }
        return null;
    }

    /// Return a still-usable connection to the pool for reuse. If the pool is
    /// full for this key, the connection is closed instead.
    pub fn checkin(self: *ConnectionPool, key: []const u8, stream: net.Stream, now_ms: i64) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const gop = self.map.getOrPut(self.gpa, key) catch {
            stream.close(self.io);
            return;
        };
        if (!gop.found_existing) {
            const owned_key = self.gpa.dupe(u8, key) catch {
                _ = self.map.remove(key);
                stream.close(self.io);
                return;
            };
            gop.key_ptr.* = owned_key;
            gop.value_ptr.* = .empty;
        }

        if (gop.value_ptr.items.len >= self.cfg.max_idle_per_host) {
            stream.close(self.io);
            return;
        }
        gop.value_ptr.append(self.gpa, .{
            .stream = stream,
            .idle_since_ms = now_ms,
        }) catch stream.close(self.io);
    }

    /// Total idle connections held (for /sentry-status).
    pub fn idleCount(self: *ConnectionPool) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var total: usize = 0;
        var it = self.map.valueIterator();
        while (it.next()) |list| total += list.items.len;
        return total;
    }
};
