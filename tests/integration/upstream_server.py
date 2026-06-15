"""
Mock upstream server for SentryGate integration tests.

A FastAPI app that simulates a real backend service:
  * GET /health  → JSON health response
  * GET /page    → an HTML page that pulls in external CSS and JS
  * GET /style.css → the stylesheet referenced by /page
  * GET /app.js    → the script referenced by /page

This is the service SentryGate proxies to. SentryGate terminates TLS in front
of it and (when configured) redirects plain HTTP to HTTPS.

Run directly for manual testing:
    python upstream_server.py --port 9000
"""

from __future__ import annotations

import argparse

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, Response

app = FastAPI(title="SentryGate Mock Upstream", docs_url=None, redoc_url=None)


HEALTH_PAYLOAD = {
    "status": "ok",
    "service": "mock-upstream",
    "version": "1.0.0",
    "checks": {"database": "up", "cache": "up"},
}


@app.get("/health")
def health() -> JSONResponse:
    """Return a deterministic JSON health document."""
    return JSONResponse(HEALTH_PAYLOAD)


PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SentryGate Test Page</title>
  <link rel="stylesheet" href="/style.css" />
</head>
<body>
  <main>
    <h1 id="title">SentryGate Upstream</h1>
    <p id="status">loading...</p>
    <button id="ping">Ping</button>
  </main>
  <script src="/app.js"></script>
</body>
</html>
"""

PAGE_CSS = """:root { --brand: #00e5a0; }
body {
  margin: 0;
  font-family: system-ui, sans-serif;
  background: #0d0d0d;
  color: #e5e7eb;
  display: grid;
  place-items: center;
  min-height: 100vh;
}
h1#title { color: var(--brand); }
button#ping {
  background: var(--brand);
  color: #0d0d0d;
  border: 0;
  padding: 0.5rem 1rem;
  border-radius: 6px;
  cursor: pointer;
}
"""

PAGE_JS = """// Minimal client script the page loads and executes.
window.SENTRYGATE_TEST = true;
document.addEventListener('DOMContentLoaded', function () {
  var status = document.getElementById('status');
  if (status) status.textContent = 'ready';
  var btn = document.getElementById('ping');
  if (btn) {
    btn.addEventListener('click', function () {
      status.textContent = 'pong';
    });
  }
});
"""


@app.get("/page", response_class=HTMLResponse)
def page() -> HTMLResponse:
    """Return an HTML page that references external CSS and JS."""
    return HTMLResponse(PAGE_HTML)


@app.get("/style.css")
def style() -> Response:
    return Response(content=PAGE_CSS, media_type="text/css")


@app.get("/app.js")
def app_js() -> Response:
    return Response(content=PAGE_JS, media_type="application/javascript")


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="SentryGate mock upstream server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
