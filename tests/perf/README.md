# SentryGate v2 — Performance Test Suite

## Overview

Twelve test scenarios covering every dimension of the 1-million-request goal:

| # | Test | What it measures |
|---|------|-----------------|
| 1 | **Baseline Throughput** | Sustained RPS, 32 workers × 30 s, root service |
| 2 | **Keepalive Throughput** | Single persistent connection, 10 000 requests |
| 3 | **Spike Test** | 0 → 128 workers burst, models flash-sale / DDoS onset |
| 4 | **Soak / Endurance** | 16 workers × 60 s, latency drift detection |
| 5 | **Rate-Limit Stress** | 50 workers flood a 5-req/s service, measures block rate |
| 6 | **Auth Throughput** | JWT HS256 validation overhead, 16 workers × 20 s |
| 6b| **Invalid Auth Flood** | 32 workers with bad JWTs — 401 path latency |
| 7 | **Large Body Relay** | 64 KB upstream responses, checks for truncation |
| 8 | **Slow Upstream** | 200 ms upstream delay, 64 workers — backpressure handling |
| 9 | **Concurrent-IP Rate Limit** | 500 unique IPs — hash table insert throughput |
| 10| **Error Path Throughput** | Upstream 500s cascade into 502 — FAILED path latency |
| 11| **Concurrency Ramp** | 1 → 256 workers, finds saturation point |
| 12| **Memory Footprint** | 100 K requests, checks active_connections settle to ~0 |

## Quick Start (Windows)

```bat
REM From the repo root:
tests\perf\run_perf.bat
```

The script builds, starts the mock upstream + SentryGate, runs all tests, then
cleans up.

## Quick Start (Linux / macOS)

```bash
chmod +x tests/perf/run_perf.sh
./tests/perf/run_perf.sh
```

## Manual Setup

If you prefer to manage processes yourself:

```bash
# 1. Build
zig build -Doptimize=ReleaseFast

# 2. Mock upstream on :9100
python3 tests/perf/upstream_perf.py 9100 &

# 3. SentryGate on :8080
./zig-out/bin/sentrygate start -c tests/perf/sentrygate_perf.toml &

# 4. Run tests
python3 tests/perf/perf_test.py

# 5. Run a single test
python3 tests/perf/perf_test.py --suite spike

# 6. Run multiple tests
python3 tests/perf/perf_test.py --suite baseline,ramp,memory

# 7. Longer soak
python3 tests/perf/perf_test.py --suite soak --soak-duration 300
```

## Available Suite Names

`baseline`, `keepalive`, `spike`, `soak`, `ratelimit`, `auth`, `auth_invalid`,
`large`, `slow`, `concurrent_ip`, `error_path`, `ramp`, `memory`

## Config

`sentrygate_perf.toml` sets up four services:

| Service | Mount | Rate limit | Use |
|---------|-------|-----------|-----|
| `root` | `/` | 1 000 000 | throughput tests |
| `api` | `/api` | 200 | standard routing tests |
| `secure` | `/secure` | 1 000 000 | auth benchmark |
| `limited` | `/limited` | 5 | rate-limit stress test |

Logging is disabled (`logging = false`) so I/O does not inflate latency numbers.

## Pass/Fail Targets

| Metric | Target |
|--------|--------|
| Baseline p99 latency | ≤ 50 ms |
| Baseline RPS (32 workers) | ≥ 2 000 |
| Spike p99 | ≤ 200 ms |
| Soak latency drift | < 20 ms (p99 2nd half − 1st half) |
| Rate-limit block rate | ≥ 80% of requests → 429 |
| Auth p99 | ≤ 100 ms |
| Large body errors | 0 truncations |
| Slow upstream p99 | ≤ 400 ms (upstream is 200 ms) |
| Concurrency ramp | 0 connection errors at all levels |
| Memory (active_conn settle) | ≤ 2 after load |

## What the Tests Verify About the Implementation

- **Keepalive loop** (`engine.core.zig` `MAX_KEEPALIVE_REQUESTS = 1000`): test 2
  sends 10 000 reqs on one connection — verifies the loop works end-to-end.
- **Concurrent future ring** (`MAX_CONCURRENT = 256`): test 11 at 256 workers
  hits the exact ceiling where the ring starts reaping oldest futures.
- **Lock-free CAS rate limiter** (`rlimit.middlewares.zig`): tests 5 and 9 generate
  the hash-table insert races that the shard-lock design is meant to survive.
- **Connection pool reuse** (`pool.core.zig`): test 2 (1 worker) measures whether
  SentryGate reuses the upstream conn; test 8 checks pool under backpressure.
- **Per-request arena reset**: test 4 (soak) would show latency growth if arenas
  leaked. Test 12 checks active_connections settle.
- **HMAC-SHA256 overhead**: test 6 isolates JWT validation cost.
- **Chunked/Content-Length relay** (`proxy.core.zig`): test 7 (large body) verifies
  no truncation in the `relayN` path.
