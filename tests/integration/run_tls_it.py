"""
SentryGate TLS integration test.

End-to-end test that exercises the full TLS path of the gateway:

  1. Generate a self-signed cert (gen_cert.py) so SentryGate can init SSL.
  2. Start the FastAPI mock upstream on http://127.0.0.1:9000 (plain HTTP).
     It serves /health (JSON) and /page (HTML referencing /style.css + /app.js).
  3. Start SentryGate built with TLS, terminating HTTPS on :8443 and running a
     plaintext HTTP→HTTPS redirect listener on :8080.
  4. Assert the expected behaviour:
       * HTTP  → 301 redirect to the HTTPS origin (Location: https://...).
       * HTTPS /health → 200 with the exact JSON health payload.
       * HTTPS /page   → 200 HTML, and the referenced /style.css and /app.js
         load with the right content types and expected markers.

The test is platform-agnostic: pass the path to the SentryGate binary via
`--gateway` (e.g. zig-out/bin/sentrygate on Linux, ...\\sentrygate.exe on
Windows). Exit code 0 = all assertions passed.

Usage:
    python run_tls_it.py --gateway ../../zig-out/bin/sentrygate
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

UPSTREAM_HOST = "127.0.0.1"
UPSTREAM_PORT = 9000
HTTPS_PORT = 8443
HTTP_PORT = 8080

EXPECTED_HEALTH = {
    "status": "ok",
    "service": "mock-upstream",
    "version": "1.0.0",
    "checks": {"database": "up", "cache": "up"},
}


# ── small console helpers ────────────────────────────────────────────────────

class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    RESET = "\033[0m"


_passed = 0
_failed = 0


def ok(msg: str) -> None:
    global _passed
    _passed += 1
    print(f"{Colors.GREEN}  PASS{Colors.RESET} {msg}")


def fail(msg: str) -> None:
    global _failed
    _failed += 1
    print(f"{Colors.RED}  FAIL{Colors.RESET} {msg}")


def info(msg: str) -> None:
    print(f"{Colors.YELLOW}==>{Colors.RESET} {msg}")


def check(cond: bool, msg: str) -> None:
    ok(msg) if cond else fail(msg)


# ── process / readiness helpers ──────────────────────────────────────────────

def wait_for_port(host: str, port: int, timeout: float = 20.0) -> bool:
    """Block until a TCP port accepts connections, or timeout."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def insecure_ssl_context() -> ssl.SSLContext:
    """A client context that accepts the self-signed test cert."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get(url: str, *, allow_redirects: bool, ctx: ssl.SSLContext | None = None):
    """Perform a GET. Returns (status, headers, body_text). Does not raise on 3xx/4xx."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    handlers = []
    if ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    if not allow_redirects:
        handlers.append(_NoRedirect)
    opener = urllib.request.build_opener(*handlers)

    try:
        resp = opener.open(url, timeout=10)
        return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")


# ── the test ─────────────────────────────────────────────────────────────────

def run(gateway_path: str, keep_tls: bool) -> int:
    procs: list[subprocess.Popen] = []
    cert_dir = os.path.join(HERE, "certs")

    try:
        # 1. Generate the self-signed certificate.
        info("generating self-signed certificate")
        rc = subprocess.run(
            [sys.executable, os.path.join(HERE, "gen_cert.py"), "--out-dir", cert_dir]
        ).returncode
        if rc != 0:
            fail("certificate generation failed")
            return 1
        ok("certificate generated")

        # 2. Start the FastAPI upstream (plain HTTP).
        info(f"starting FastAPI upstream on http://{UPSTREAM_HOST}:{UPSTREAM_PORT}")
        up = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "upstream_server.py"),
             "--host", UPSTREAM_HOST, "--port", str(UPSTREAM_PORT)],
        )
        procs.append(up)
        if not wait_for_port(UPSTREAM_HOST, UPSTREAM_PORT):
            fail("upstream did not come up")
            return 1
        ok("upstream is listening")

        # 3. Start SentryGate (TLS termination + redirect). Run in the foreground
        #    so this process owns it and we can tear it down cleanly.
        info(f"starting SentryGate (HTTPS :{HTTPS_PORT}, HTTP redirect :{HTTP_PORT})")
        gw = subprocess.Popen(
            [gateway_path, "start", "-c", "sentrygate_tls.toml", "--foreground"],
            cwd=HERE,
        )
        procs.append(gw)

        if not wait_for_port("127.0.0.1", HTTPS_PORT):
            fail("gateway HTTPS port did not come up (was the binary built with -Dtls=true?)")
            return 1
        ok("gateway HTTPS listener is up")
        if not wait_for_port("127.0.0.1", HTTP_PORT):
            fail("gateway HTTP redirect port did not come up")
            return 1
        ok("gateway HTTP redirect listener is up")

        ctx = insecure_ssl_context()

        # ── Assertion 1: HTTP → HTTPS redirect ───────────────────────────────
        info("checking HTTP → HTTPS redirect")
        status, headers, _ = http_get(
            f"http://127.0.0.1:{HTTP_PORT}/health", allow_redirects=False
        )
        check(status in (301, 302, 307, 308), f"HTTP returns redirect status (got {status})")
        location = headers.get("Location", "")
        check(location.startswith("https://"),
              f"redirect Location points to https (got '{location}')")
        check("/health" in location, "redirect preserves the request path")

        # ── Assertion 2: HTTPS /health returns the expected JSON ──────────────
        info("checking HTTPS /health JSON response")
        status, headers, body = http_get(
            f"https://127.0.0.1:{HTTPS_PORT}/health", allow_redirects=True, ctx=ctx
        )
        check(status == 200, f"/health returns 200 over HTTPS (got {status})")
        ctype = headers.get("Content-Type", "")
        check("application/json" in ctype, f"/health content-type is JSON (got '{ctype}')")
        try:
            import json
            payload = json.loads(body)
        except Exception:
            payload = None
        check(payload == EXPECTED_HEALTH,
              "/health body matches the expected JSON payload")

        # ── Assertion 3: HTTPS /page renders HTML + CSS + JS ──────────────────
        info("checking HTTPS /page HTML + assets")
        status, headers, html = http_get(
            f"https://127.0.0.1:{HTTPS_PORT}/page", allow_redirects=True, ctx=ctx
        )
        check(status == 200, f"/page returns 200 over HTTPS (got {status})")
        check("text/html" in headers.get("Content-Type", ""), "/page content-type is HTML")
        check("<h1 id=\"title\">" in html, "/page HTML contains the expected title element")
        check('href="/style.css"' in html, "/page references the stylesheet")
        check('src="/app.js"' in html, "/page references the script")

        # Stylesheet
        status, headers, css = http_get(
            f"https://127.0.0.1:{HTTPS_PORT}/style.css", allow_redirects=True, ctx=ctx
        )
        check(status == 200, f"/style.css returns 200 (got {status})")
        check("text/css" in headers.get("Content-Type", ""), "/style.css content-type is CSS")
        check("--brand" in css and "button#ping" in css, "/style.css contains expected rules")

        # Script
        status, headers, js = http_get(
            f"https://127.0.0.1:{HTTPS_PORT}/app.js", allow_redirects=True, ctx=ctx
        )
        check(status == 200, f"/app.js returns 200 (got {status})")
        jtype = headers.get("Content-Type", "")
        check("javascript" in jtype, f"/app.js content-type is JS (got '{jtype}')")
        check("SENTRYGATE_TEST" in js, "/app.js contains the expected client marker")

        # ── summary ───────────────────────────────────────────────────────────
        print()
        info(f"results: {_passed} passed, {_failed} failed")
        return 0 if _failed == 0 else 1

    finally:
        for p in reversed(procs):
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        # Remove the PID file the gateway writes in its working directory.
        try:
            os.remove(os.path.join(HERE, "sentrygate.pid"))
        except OSError:
            pass
        if not keep_tls:
            shutil.rmtree(cert_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="SentryGate TLS integration test")
    parser.add_argument(
        "--gateway",
        required=True,
        help="Path to the SentryGate binary (built with -Dtls=true).",
    )
    parser.add_argument(
        "--keep-certs",
        action="store_true",
        help="Do not delete the generated certs directory on exit.",
    )
    args = parser.parse_args()

    gw = args.gateway
    if not os.path.exists(gw):
        # Allow passing a bare name resolvable on PATH.
        resolved = shutil.which(gw)
        if resolved is None:
            print(f"{Colors.RED}gateway binary not found: {gw}{Colors.RESET}", file=sys.stderr)
            return 1
        gw = resolved

    return run(os.path.abspath(gw), args.keep_certs)


if __name__ == "__main__":
    raise SystemExit(main())
