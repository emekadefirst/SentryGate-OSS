"""Tiny mock upstream for end-to-end proxy testing.

Echoes the request method and path back as JSON so the test can verify that
prefix stripping and forwarding worked correctly.
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    # Speak HTTP/1.1 so keep-alive is the default — lets us verify the
    # gateway's upstream connection pool actually reuses connections.
    protocol_version = "HTTP/1.1"

    # Class-level counter of distinct upstream connections accepted.
    def setup(self):
        super().setup()
        type(self).conn_count = getattr(type(self), "conn_count", 0) + 1

    def _respond(self):
        conns = getattr(type(self), "conn_count", 0)
        body = (
            f'{{"method":"{self.command}","path":"{self.path}",'
            f'"upstream_conns":{conns}}}'
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._respond()

    def do_POST(self):
        # Drain any request body so the connection closes cleanly.
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        self._respond()

    def log_message(self, *args):
        pass  # quiet


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
