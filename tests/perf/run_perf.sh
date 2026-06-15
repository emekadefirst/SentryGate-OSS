#!/usr/bin/env bash
# SentryGate v2 — Linux/macOS performance test launcher
#
# Usage:
#   ./tests/perf/run_perf.sh                    -- all tests
#   ./tests/perf/run_perf.sh baseline           -- single test
#   ./tests/perf/run_perf.sh spike,ramp,memory  -- comma-separated
#   ./tests/perf/run_perf.sh soak --soak-duration 120
#
# Prerequisites:
#   Python 3.9+, Zig 0.16
#
# Run from the repo root.

set -euo pipefail

SUITE="${1:-all}"
shift 2>/dev/null || true          # absorb if no extra args
EXTRA="$*"                         # any remaining flags passed through

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# ── Cleanup trap ──────────────────────────────────────────────────────────
UPSTREAM_PID=""
GATEWAY_PID=""
cleanup() {
    echo ""
    echo "[run_perf] Stopping background processes..."
    [[ -n "$UPSTREAM_PID" ]] && kill "$UPSTREAM_PID" 2>/dev/null || true
    [[ -n "$GATEWAY_PID"  ]] && kill "$GATEWAY_PID"  2>/dev/null || true
}
trap cleanup EXIT

# ── Build ─────────────────────────────────────────────────────────────────
echo "[run_perf] Building SentryGate (ReleaseFast)..."
zig build -Doptimize=ReleaseFast
echo "[run_perf] Build OK."

# ── Start mock upstream ───────────────────────────────────────────────────
echo "[run_perf] Starting mock upstream on :9100..."
python3 tests/perf/upstream_perf.py 9100 &
UPSTREAM_PID=$!
sleep 1

# ── Start SentryGate ──────────────────────────────────────────────────────
echo "[run_perf] Starting SentryGate on :8080..."
./zig-out/bin/sentrygate start -c tests/perf/sentrygate_perf.toml &
GATEWAY_PID=$!
sleep 1

# ── Run tests ─────────────────────────────────────────────────────────────
echo "[run_perf] Running suite: $SUITE"
python3 tests/perf/perf_test.py --suite "$SUITE" $EXTRA
TEST_EXIT=$?

echo "[run_perf] Done. Exit code: $TEST_EXIT"
exit $TEST_EXIT
