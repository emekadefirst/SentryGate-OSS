@echo off
REM SentryGate v2 — Windows performance test launcher
REM
REM Usage:
REM   run_perf.bat                    -- runs all tests (default soak 60 s)
REM   run_perf.bat baseline           -- single test by name
REM   run_perf.bat spike,ramp,memory  -- comma-separated tests
REM   run_perf.bat soak --soak-duration 120
REM
REM Prerequisites:
REM   Python 3.9+   (python must be on PATH)
REM   Zig 0.16      (zig must be on PATH)
REM
REM This script:
REM   1. Builds SentryGate in ReleaseFast mode
REM   2. Starts the mock upstream on :9100
REM   3. Starts SentryGate on :8080
REM   4. Runs the Python performance suite
REM   5. Kills background processes on exit

setlocal enabledelayedexpansion

set SUITE=%~1
if "%SUITE%"=="" set SUITE=all

set EXTRA=%~2 %~3 %~4

REM ── Build ──────────────────────────────────────────────────────────────────
echo [run_perf] Building SentryGate (ReleaseFast)...
cd /d "%~dp0..\.."
zig build -Doptimize=ReleaseFast
if errorlevel 1 (
    echo [run_perf] Build failed. Aborting.
    exit /b 1
)
echo [run_perf] Build OK.

REM ── Start mock upstream ────────────────────────────────────────────────────
echo [run_perf] Starting mock upstream on :9100 ...
start /b "" python tests\perf\upstream_perf.py 9100
set UPSTREAM_STARTED=1
REM Give the upstream a moment to bind
timeout /t 2 /nobreak >nul

REM ── Start SentryGate ───────────────────────────────────────────────────────
echo [run_perf] Starting SentryGate on :8080 ...
start /b "" zig-out\bin\sentrygate.exe start -c tests\perf\sentrygate_perf.toml
set GATEWAY_STARTED=1
REM Give SentryGate a moment to bind
timeout /t 2 /nobreak >nul

REM ── Run tests ─────────────────────────────────────────────────────────────
echo [run_perf] Running suite: %SUITE%
python tests\perf\perf_test.py --suite "%SUITE%" %EXTRA%
set TEST_EXIT=%errorlevel%

REM ── Cleanup ───────────────────────────────────────────────────────────────
echo [run_perf] Stopping background processes...
REM Kill by port — taskkill on image name as fallback
taskkill /f /im sentrygate.exe >nul 2>&1
taskkill /f /im python.exe >nul 2>&1

echo [run_perf] Done. Exit code: %TEST_EXIT%
exit /b %TEST_EXIT%
