//! Rate limiter for SentryGate v2 — token bucket per (ip[:service]) key.
//!
//! Behaviour is a faithful port of v1's `SentryRateLimiter` (DEV.md, Rate
//! Limiter spec §1):
//!   - capacity tokens per bucket (default 60, per-service configurable)
//!   - refill 1 token/second, capped at capacity
//!   - a brand-new IP starts with (capacity - 1) tokens; its first request is
//!     always allowed
//!   - blocked when tokens < 1
//!   - compound key "ip:service" gives per-service isolation
//!   - a background sweep evicts fully-refilled buckets every 120s
//!   - at most `max_keys` tracked buckets
//!
//! Phase 3 implementation (DEV.md Rate Limiter spec §2-§6):
//!   - Fixed, pre-allocated open-addressed hash table (power-of-two capacity).
//!     Never grows, never triggers GC, bounded memory.
//!   - HOT PATH (existing IP) is LOCK-FREE: token refill+consume is a single
//!     atomic compare-and-swap over the packed (tokens, last_refill_ms) state.
//!   - WRITE PATH (first-seen IP insert + CLOCK eviction) takes a per-slot
//!     shard lock (64 shards keyed by slot index, so writes to any one slot are
//!     mutually exclusive while reads stay lock-free).
//!   - Memory-safe by construction: slots live for the whole process, so a
//!     concurrent lock-free reader can never dereference freed memory. The only
//!     possible effect of a read/evict race is an occasional miscount, which is
//!     the documented CLOCK-approximation tradeoff.

const std = @import("std");
const types = @import("../core/types.core.zig");
const Clock = types.Clock;

/// Inline key capacity. Fits "ipv6:service" (IPv6 ~45 + ':' + service ≤ 63).
const MAX_KEY = 112;
/// Number of shard locks. Writes to slot i take shard (i & (SHARDS-1)).
const SHARDS = 64;

pub const RateLimitConfig = struct {
    /// Maximum number of tracked buckets. Rounded up to a power of two for the
    /// table capacity.
    max_keys: usize = 100_000,
    /// Default capacity when a service doesn't override it.
    default_capacity: u32 = 60,
    /// Sweep interval in seconds.
    cleanup_interval_s: u64 = 120,
};

/// One slot in the open-addressed table.
/// `state` packs tokens (low 32 bits, fixed-point ×1000) and last_refill_ms
/// (high 32 bits) so both update atomically in one u64 CAS.
const Slot = struct {
    key: [MAX_KEY]u8 = undefined,
    key_len: u16 = 0,
    state: std.atomic.Value(u64) = .{ .raw = 0 },
    referenced: std.atomic.Value(u8) = .{ .raw = 0 },
    occupied: std.atomic.Value(u8) = .{ .raw = 0 },
};

inline fn packState(tokens_fp: u32, refill_ms: u32) u64 {
    return (@as(u64, refill_ms) << 32) | @as(u64, tokens_fp);
}
inline fn unpackTokens(s: u64) u32 {
    return @truncate(s);
}
inline fn unpackRefill(s: u64) u32 {
    return @truncate(s >> 32);
}

/// Mutable zero-length fallback so `init` can degrade gracefully on allocation
/// failure without a const-coercion error.
var empty_slots = [_]Slot{};

pub const RateLimiter = struct {
    slots: []Slot,
    capacity: usize, // power of two
    mask: usize,
    shard_locks: [SHARDS]std.Io.Mutex,
    clock_hand: std.atomic.Value(usize),
    occupancy: std.atomic.Value(usize),
    cfg: RateLimitConfig,
    gpa: std.mem.Allocator,
    io: std.Io,

    pub fn init(io: std.Io, gpa: std.mem.Allocator, cfg: RateLimitConfig) RateLimiter {
        const cap = std.math.ceilPowerOfTwo(usize, @max(cfg.max_keys, 4)) catch (1 << 17);
        const slots: []Slot = gpa.alloc(Slot, cap) catch empty_slots[0..0];
        for (slots) |*s| s.* = .{};
        var locks: [SHARDS]std.Io.Mutex = undefined;
        for (&locks) |*l| l.* = .init;
        return .{
            .slots = slots,
            .capacity = if (slots.len == 0) 0 else cap,
            .mask = if (slots.len == 0) 0 else cap - 1,
            .shard_locks = locks,
            .clock_hand = .{ .raw = 0 },
            .occupancy = .{ .raw = 0 },
            .cfg = cfg,
            .gpa = gpa,
            .io = io,
        };
    }

    pub fn deinit(self: *RateLimiter) void {
        if (self.slots.len > 0) self.gpa.free(self.slots);
    }

    fn shardLock(self: *RateLimiter, slot_idx: usize) *std.Io.Mutex {
        return &self.shard_locks[slot_idx & (SHARDS - 1)];
    }

    /// Returns true if the request should be BLOCKED (rate limit exceeded),
    /// false if allowed (one token consumed).
    pub fn isSpamming(
        self: *RateLimiter,
        ip: []const u8,
        capacity: u32,
        service: ?[]const u8,
    ) bool {
        if (self.capacity == 0) return false; // allocation failed: fail open
        const now_ms: u32 = @truncate(@as(u64, @bitCast(Clock.nowMs(self.io))));
        const cap_fp: u32 = capacity *| 1000;

        var key_buf: [MAX_KEY]u8 = undefined;
        const key = buildKey(&key_buf, ip, service) orelse return false; // too long: fail open

        const h = hashKey(key);

        // ── Phase 1: lock-free probe for an existing bucket ────────────────
        var probe = h & self.mask;
        var dist: usize = 0;
        while (dist < self.capacity) : ({
            probe = (probe + 1) & self.mask;
            dist += 1;
        }) {
            const slot = &self.slots[probe];
            if (slot.occupied.load(.acquire) == 0) break; // empty -> go insert

            if (slot.key_len == key.len and std.mem.eql(u8, slot.key[0..slot.key_len], key)) {
                slot.referenced.store(1, .monotonic);
                return consumeToken(slot, cap_fp, now_ms);
            }
        }

        // ── Phase 2: first-seen IP -> insert under a shard lock ────────────
        return self.insertAndConsume(key, cap_fp, now_ms, h);
    }

    fn insertAndConsume(self: *RateLimiter, key: []const u8, cap_fp: u32, now_ms: u32, h: usize) bool {
        var probe = h & self.mask;
        var dist: usize = 0;
        while (dist < self.capacity) : ({
            probe = (probe + 1) & self.mask;
            dist += 1;
        }) {
            const slot = &self.slots[probe];
            const lock = self.shardLock(probe);
            lock.lockUncancelable(self.io);

            // Re-check under the lock: another thread may have filled this slot.
            if (slot.occupied.load(.acquire) == 0) {
                // Claim this empty slot for our key.
                @memcpy(slot.key[0..key.len], key);
                slot.key_len = @intCast(key.len);
                const initial: u32 = if (cap_fp >= 1000) cap_fp - 1000 else 0;
                slot.state.store(packState(initial, now_ms), .release);
                slot.referenced.store(1, .monotonic);
                slot.occupied.store(1, .release);
                lock.unlock(self.io);
                _ = self.occupancy.fetchAdd(1, .monotonic);
                return false; // first request from a new IP is always allowed
            }

            // Slot taken — if it's actually our key (race), consume from it.
            if (slot.key_len == key.len and std.mem.eql(u8, slot.key[0..slot.key_len], key)) {
                lock.unlock(self.io);
                return consumeToken(slot, cap_fp, now_ms);
            }
            lock.unlock(self.io);
            // else continue probing for an empty slot.
        }

        // Table full (no empty slot found): evict one via the clock hand, then
        // retry the insert once.
        self.evictOne();
        return self.insertAfterEvict(key, cap_fp, now_ms, h);
    }

    /// Single insert attempt after an eviction freed a slot. If still full,
    /// fail open (allow) rather than spin.
    fn insertAfterEvict(self: *RateLimiter, key: []const u8, cap_fp: u32, now_ms: u32, h: usize) bool {
        var probe = h & self.mask;
        var dist: usize = 0;
        while (dist < self.capacity) : ({
            probe = (probe + 1) & self.mask;
            dist += 1;
        }) {
            const slot = &self.slots[probe];
            const lock = self.shardLock(probe);
            lock.lockUncancelable(self.io);
            if (slot.occupied.load(.acquire) == 0) {
                @memcpy(slot.key[0..key.len], key);
                slot.key_len = @intCast(key.len);
                const initial: u32 = if (cap_fp >= 1000) cap_fp - 1000 else 0;
                slot.state.store(packState(initial, now_ms), .release);
                slot.referenced.store(1, .monotonic);
                slot.occupied.store(1, .release);
                lock.unlock(self.io);
                _ = self.occupancy.fetchAdd(1, .monotonic);
                return false;
            }
            lock.unlock(self.io);
        }
        return false; // fail open
    }

    /// Seconds until at least one token refills for this key. For Retry-After.
    pub fn retryAfterSeconds(self: *RateLimiter, ip: []const u8, service: ?[]const u8) u32 {
        if (self.capacity == 0) return 1;
        var key_buf: [MAX_KEY]u8 = undefined;
        const key = buildKey(&key_buf, ip, service) orelse return 1;
        const slot = self.findSlot(key) orelse return 1;
        const tokens = unpackTokens(slot.state.load(.acquire));
        if (tokens >= 1000) return 0;
        const deficit_fp = 1000 - tokens;
        return @intCast((@as(u64, deficit_fp) + 999) / 1000);
    }

    /// Locate the slot holding `key`, or null. Lock-free read.
    fn findSlot(self: *RateLimiter, key: []const u8) ?*Slot {
        const h = hashKey(key);
        var probe = h & self.mask;
        var dist: usize = 0;
        while (dist < self.capacity) : ({
            probe = (probe + 1) & self.mask;
            dist += 1;
        }) {
            const slot = &self.slots[probe];
            if (slot.occupied.load(.acquire) == 0) return null;
            if (slot.key_len == key.len and std.mem.eql(u8, slot.key[0..slot.key_len], key))
                return slot;
        }
        return null;
    }

    /// Evict the slot under the clock hand unconditionally (used when the table
    /// is full). Returns true if a slot was freed.
    fn evictOne(self: *RateLimiter) void {
        const idx = self.clock_hand.fetchAdd(1, .monotonic) & self.mask;
        const slot = &self.slots[idx];
        const lock = self.shardLock(idx);
        lock.lockUncancelable(self.io);
        defer lock.unlock(self.io);
        if (slot.occupied.load(.acquire) == 1) {
            slot.occupied.store(0, .release);
            slot.key_len = 0;
            _ = self.occupancy.fetchSub(1, .monotonic);
        }
    }

    /// One synchronous eviction sweep: removes buckets that have fully refilled
    /// (no longer rate-limited), mirroring v1's 120s cleanup, plus CLOCK
    /// second-chance eviction when the table is over 80% full.
    pub fn runEvictionSweep(self: *RateLimiter) void {
        if (self.capacity == 0) return;
        const now_ms: u32 = @truncate(@as(u64, @bitCast(Clock.nowMs(self.io))));
        const cap_fp: u32 = self.cfg.default_capacity *| 1000;

        var i: usize = 0;
        while (i < self.capacity) : (i += 1) {
            const slot = &self.slots[i];
            if (slot.occupied.load(.acquire) == 0) continue;

            const s = slot.state.load(.acquire);
            const tokens = unpackTokens(s);
            const refill_ms = unpackRefill(s);
            const elapsed: u32 = now_ms -% refill_ms;
            const projected: u32 = tokens +| elapsed;

            const fully_refilled = projected >= cap_fp;
            var evict = fully_refilled;

            // CLOCK second chance only matters under memory pressure.
            const load_pct = self.occupancy.load(.monotonic) * 100 / self.capacity;
            if (!evict and load_pct > 80) {
                if (slot.referenced.load(.monotonic) == 1) {
                    slot.referenced.store(0, .monotonic);
                } else {
                    evict = true;
                }
            }

            if (evict) {
                const lock = self.shardLock(i);
                lock.lockUncancelable(self.io);
                if (slot.occupied.load(.acquire) == 1) {
                    slot.occupied.store(0, .release);
                    slot.key_len = 0;
                    _ = self.occupancy.fetchSub(1, .monotonic);
                }
                lock.unlock(self.io);
            }
        }
    }

    /// Background sweep thread entry point. Loops until the process exits.
    pub fn evictionThreadMain(self: *RateLimiter) void {
        const interval = std.Io.Duration.fromSeconds(@intCast(self.cfg.cleanup_interval_s));
        while (true) {
            std.Io.sleep(self.io, interval, .awake) catch return;
            self.runEvictionSweep();
        }
    }

    /// Number of currently tracked buckets (for /sentry-status).
    pub fn trackedKeys(self: *RateLimiter) usize {
        return self.occupancy.load(.monotonic);
    }

    /// Test-only: rewind a bucket's last-refill time by `ms`. Returns false if
    /// no such key.
    pub fn backdateForTest(self: *RateLimiter, ip: []const u8, service: ?[]const u8, ms: i64) bool {
        var key_buf: [MAX_KEY]u8 = undefined;
        const key = buildKey(&key_buf, ip, service) orelse return false;
        const slot = self.findSlot(key) orelse return false;
        const s = slot.state.load(.acquire);
        const new_refill: u32 = unpackRefill(s) -% @as(u32, @truncate(@as(u64, @bitCast(ms))));
        slot.state.store(packState(unpackTokens(s), new_refill), .release);
        return true;
    }
};

/// Atomic refill + consume on an existing slot. Lock-free CAS loop.
/// Returns true (BLOCKED) if fewer than 1 token after refill, else consumes
/// one token and returns false (ALLOWED).
fn consumeToken(slot: *Slot, cap_fp: u32, now_ms: u32) bool {
    while (true) {
        const old = slot.state.load(.acquire);
        const old_tokens = unpackTokens(old);
        const old_refill = unpackRefill(old);

        const elapsed: u32 = now_ms -% old_refill; // wrapping subtraction
        // 1 token/sec == 1 fixed-point unit per ms. Saturating add, capped.
        const refilled: u32 = @min(cap_fp, old_tokens +| elapsed);

        if (refilled < 1000) {
            // Blocked. Best-effort update of refill time so elapsed doesn't
            // accumulate unbounded; ignore CAS failure (another thread updated).
            const blocked_state = packState(refilled, now_ms);
            _ = slot.state.cmpxchgWeak(old, blocked_state, .acq_rel, .monotonic);
            return true;
        }

        const new_state = packState(refilled - 1000, now_ms);
        if (slot.state.cmpxchgWeak(old, new_state, .acq_rel, .monotonic) == null) {
            return false; // consumed
        }
        // CAS lost a race — retry with a fresh read.
    }
}

/// Build the compound key into `buf`. Returns null if it doesn't fit.
fn buildKey(buf: []u8, ip: []const u8, service: ?[]const u8) ?[]const u8 {
    if (service) |svc| {
        const total = ip.len + 1 + svc.len;
        if (total > buf.len) return null;
        @memcpy(buf[0..ip.len], ip);
        buf[ip.len] = ':';
        @memcpy(buf[ip.len + 1 ..][0..svc.len], svc);
        return buf[0..total];
    }
    if (ip.len > buf.len) return null;
    @memcpy(buf[0..ip.len], ip);
    return buf[0..ip.len];
}

/// FNV-1a hash over the compound key.
fn hashKey(key: []const u8) usize {
    var h: u64 = 14695981039346656037;
    for (key) |b| {
        h ^= b;
        h *%= 1099511628211;
    }
    return @intCast(h);
}
