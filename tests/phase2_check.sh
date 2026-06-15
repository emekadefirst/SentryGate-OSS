#!/usr/bin/env bash
# Phase 2 end-to-end smoke test. Assumes gateway on :8080 and mock upstream on :9000.
set -u
BASE=http://localhost:8080

echo "no-token:   $(curl -s -o /dev/null -w '%{http_code}' $BASE/secure/data)"
echo "bad-token:  $(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer bad.tok.sig' $BASE/secure/data)"

JWT=$(python tests/make_jwt.py supersecret)
echo "good-token: $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $JWT" $BASE/secure/data)"

echo "api proxy:  $(curl -s -o /dev/null -w '%{http_code}' $BASE/api/users)"

echo "--- rate limit (secure has rate_limit=5; first hits already used some) ---"
JWT=$(python tests/make_jwt.py supersecret)
for i in $(seq 1 8); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $JWT" $BASE/secure/r$i)
  echo "req $i: $code"
done
