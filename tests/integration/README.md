# SentryGate TLS Integration Test

End-to-end test that proves the gateway's TLS path works: it terminates HTTPS,
redirects plaintext HTTP to HTTPS, and correctly proxies a real backend's JSON
API and a static HTML/CSS/JS page.

## Topology

```
                         ┌─────────────────────────────────────┐
 client ─HTTP  :8080───▶ │ SentryGate                          │
                         │   :8080  redirect listener ─301──▶   │ ─▶ https://host:8443
 client ─HTTPS :8443───▶ │   :8443  TLS termination   ─proxy─▶  │ ─▶ http://127.0.0.1:9000
                         └─────────────────────────────────────┘            │
                                                                            ▼
                                                          FastAPI upstream (plain HTTP)
                                                            GET /health  → JSON
                                                            GET /page    → HTML + /style.css + /app.js
```

SentryGate is the component that "has SSL init": it loads the self-signed cert
and terminates TLS. The FastAPI app is the plain-HTTP backend it proxies to
(SentryGate's upstream proxy is HTTP-only by design — TLS is terminated at the
edge).

## Files

| File | Purpose |
|------|---------|
| `gen_cert.py` | Generate a self-signed `localhost` cert + key (via `cryptography`, falls back to the `openssl` CLI). |
| `upstream_server.py` | FastAPI backend: `/health` (JSON), `/page` (HTML), `/style.css`, `/app.js`. |
| `sentrygate_tls.toml` | Gateway config: HTTPS on `:8443`, HTTP→HTTPS redirect on `:8080`, proxy to `:9000`. |
| `run_tls_it.py` | Orchestrates cert → upstream → gateway and runs all assertions. |
| `requirements.txt` | Python dependencies. |

## What it asserts

1. **HTTP → HTTPS redirect** — a plaintext request to `:8080` returns a 3xx with
   `Location: https://...` preserving the path. (Only happens because TLS/SSL is
   active.)
2. **JSON health** — `GET https://host:8443/health` returns `200` with the exact
   expected JSON document and `application/json` content type.
3. **Page render** — `GET https://host:8443/page` returns the HTML, and the
   referenced `/style.css` (with `text/css`) and `/app.js` (with a JS content
   type and the `SENTRYGATE_TEST` marker) all load successfully.

## Run locally

Requires a TLS-enabled build, which needs the OpenSSL development libraries.

```sh
# Linux
sudo apt-get install -y libssl-dev pkg-config
zig build -Dtls=true -Doptimize=ReleaseFast
python -m pip install -r tests/integration/requirements.txt
python tests/integration/run_tls_it.py --gateway zig-out/bin/sentrygate
```

```pwsh
# Windows (native OpenSSL via Chocolatey)
choco install openssl -y
zig build -Dtls=true -Dopenssl="C:\Program Files\OpenSSL-Win64" -Doptimize=ReleaseFast
python -m pip install -r tests/integration/requirements.txt
python tests/integration/run_tls_it.py --gateway zig-out\bin\sentrygate.exe
```

Exit code `0` means every assertion passed.

## CI

`.github/workflows/integration-tls.yml` runs three jobs:

- **build** — unit tests + verify the TLS build compiles (Linux).
- **test-linux** — TLS build + full integration assertions on Ubuntu.
- **test-windows** — TLS build + full integration assertions on Windows.
