@echo off
REM ============================================================================
REM KAIROS - Interactive Gateway Module Runner
REM ============================================================================

cd /d "%~dp0\.."

echo =====================================================================
echo   Starting KAIROS Gateway Test Bench...
echo =====================================================================

node scripts\gateway_cli.js
if errorlevel 1 (
    pause
)
