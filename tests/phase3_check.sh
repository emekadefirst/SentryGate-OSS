#!/usr/bin/env bash
# Phase 3 checks: client keepalive, response framing, concurrency.
set -u
BASE=http://localhost:8080

echo "=== keepalive: 3 requests, expect num_connects=1 total (reuse) ==="
curl -s -o /dev/null \
  -w 'conns=%{num_connects} code1=%{response_code}\n' \
  $BASE/api/a $BASE/api/b $BASE/api/c

echo "=== framing: body correctness ==="
echo "users -> $(curl -s $BASE/api/users)"
echo "hello -> $(curl -s $BASE/hello)"

echo "=== POST body still forwarded ==="
echo "post  -> $(curl -s -X POST -d '{"x":1}' $BASE/api/data)"

echo "=== concurrency: 20 parallel requests ==="
pids=()
ok=0
for i in $(seq 1 20); do
  ( curl -s -o /dev/null -w '%{response_code}' $BASE/api/c$i ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
echo "all 20 parallel requests completed"

echo "=== status (active_connections should settle near 0) ==="
curl -s $BASE/sentry-status; echo
