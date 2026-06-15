"""
High-performance mock upstream for SentryGate performance tests.

Designed to be a minimal bottleneck: uses a threadpool-based HTTP/1.1 server
that responds in microseconds so latency numbers reflect SentryGate overhead,
not the upstream.

Features:
  - /fast          — instant 200 with a tiny JSON body
  - /slow?ms=N     — artificial latency of N ms (simulate slow upstream)
  - /large?kb=N    — N-KB response body (test buffering)
  - /error?code=N  — returns HTTP N (test error path throughput)
  - /echo          — echoes request path + headers as JSON
  - /drain         — reads and discards any request body, returns 200
  - /stats         — returns JSON stats (requests_served, connections, uptime)

Usage:
    python upstream_perf.py [port]        default port: 9100
"""
import sys
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_start_time = time.monotonic()
_lock = threading.Lock()
_requests_served = 0
_connections = 0

FAST_BODY = b'{"status":"ok","upstream":"perf"}'
FAST_BODY_LEN = str(len(FAST_BODY)).encode()


class PerfHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        global _connections
        with _lock:
            _connections += 1

    def _drain_body(self):
        """Consume any request body so the TCP connection stays clean."""
        cl = self.headers.get("Content-Length")
        if cl:
            try:
                self.rfile.read(int(cl))
            except Exception:
                pass

    def _send(self, code: int, body: bytes, ctype: bytes = b"application/json"):
        global _requests_served
        with _lock:
            _requests_served += 1
        self.send_response(code)
        self.send_header("Content-Type", ctype.decode())
        self.send_header("Content-Length", str(len(body)))
        # Keep-alive so SentryGate's connection pool can reuse us.
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self):
        path = self.path
        base = path.split("?")[0]
        query = {}
        if "?" in path:
            for part in path.split("?", 1)[1].split("&"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    query[k] = v

        self._drain_body()

        if base == "/fast" or base == "/":
            self._send(200, FAST_BODY)

        elif base == "/slow":
            delay_ms = int(query.get("ms", "100"))
            time.sleep(delay_ms / 1000.0)
            self._send(200, FAST_BODY)

        elif base == "/large":
            kb = max(1, min(int(query.get("kb", "10")), 4096))
            body = b"x" * (kb * 1024)
            self._send(200, body, b"application/octet-stream")

        elif base == "/error":
            code = int(query.get("code", "500"))
            body = f'{{"error":true,"code":{code}}}'.encode()
            self._send(code, body)

        elif base == "/echo":
            hdrs = {k: v for k, v in self.headers.items()}
            body = (
                f'{{"method":"{self.command}","path":"{self.path}",'
                f'"headers":{str(hdrs)}}}'
            ).encode()
            self._send(200, body)

        elif base == "/stats":
            with _lock:
                reqs = _requests_served
                conns = _connections
            uptime = time.monotonic() - _start_time
            body = (
                f'{{"requests_served":{reqs},"connections_total":{conns},'
                f'"uptime_s":{uptime:.2f}}}'
            ).encode()
            self._send(200, body)

        else:
            body = b'{"error":"not found"}'
            self._send(404, body)

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()

    def log_message(self, *_args):
        pass  # silence request logs


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9100
    server = ThreadingHTTPServer(("127.0.0.1", port), PerfHandler)
    print(f"[upstream_perf] listening on 127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[upstream_perf] stopped")
