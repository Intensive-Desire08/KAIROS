@echo off
REM ============================================================================
REM KAIROS - Interactive Gateway Module Runner
REM ============================================================================

cd /d "%~dp0\.."

echo =====================================================================
echo   Starting KAIROS Gateway Test Bench...
echo =====================================================================

REM Start Gateway REST/WebSocket server on :3000 if not already listening
powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 http://127.0.0.1:3000/health | Out-Null; exit 0 } catch { exit 1 }"
IF ERRORLEVEL 1 (
    echo [Info] Starting KAIROS Gateway Server on port 3000 [dev session TTL=7200s]...
    set "SESSION_DEFAULT_LIFETIME_SECONDS=7200"
    set "SESSION_MAX_LIFETIME_SECONDS=7200"
    start "KAIROS Gateway Server" /MIN node nodejs\server.js
    timeout /t 2 /nobreak >nul
) ELSE (
    echo [Info] Gateway Server already listening on port 3000.
)

node scripts\gateway_cli.js
if errorlevel 1 (
    pause
)
