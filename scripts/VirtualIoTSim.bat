@echo off
REM ============================================================================
REM KAIROS - Virtual IoT Device Simulator Launcher
REM ============================================================================

cd /d "%~dp0\.."

echo =====================================================================
echo   Starting KAIROS VirtualIoTSim...
echo =====================================================================

where node >nul 2>&1
if errorlevel 1 (
    echo [Error] Node.js not found in PATH. Please install Node.js 18+.
    pause
    exit /b 1
)

if not exist "nodejs\node_modules\ws" (
    echo [Error] Missing nodejs dependencies. Run 'npm install' inside nodejs\.
    pause
    exit /b 1
)

node scripts\virtual_iot_sim.js
if errorlevel 1 (
    pause
)
