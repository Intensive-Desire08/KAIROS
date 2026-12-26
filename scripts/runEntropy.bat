@echo off
REM ============================================================================
REM KAIROS - Interactive Entropy Module Runner
REM ============================================================================

cd /d "%~dp0\.."

echo =====================================================================
echo   Starting KAIROS Entropy Module Test Bench...
echo =====================================================================

REM Ensure EntropyCLI executable exists
IF NOT EXIST "build\bin\EntropyCLI.exe" (
    echo [Info] EntropyCLI.exe not found in build\bin\. Building target...
    cmake --build build --target EntropyCLI --config Release
    IF NOT EXIST "build\bin\EntropyCLI.exe" (
        echo [Error] Failed to build EntropyCLI.exe. Please build project first.
        pause
        exit /b 1
    )
)

REM Check if backend daemon EntropyModule.exe exists
IF NOT EXIST "build\bin\EntropyModule.exe" (
    echo [Info] EntropyModule.exe not found. Building target...
    cmake --build build --target EntropyModule --config Release
)

REM Start EntropyModule daemon on :8080 if not already listening
powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 http://127.0.0.1:8080/health | Out-Null; exit 0 } catch { exit 1 }"
IF ERRORLEVEL 1 (
    echo [Info] Starting EntropyModule.exe on port 8080...
    start "KAIROS EntropyModule" /MIN "build\bin\EntropyModule.exe" "config\backend_config.json"
    timeout /t 2 /nobreak >nul
) ELSE (
    echo [Info] EntropyModule already listening on port 8080.
)

echo [Info] Launching Entropy Module Interactive CLI...
"build\bin\EntropyCLI.exe" 127.0.0.1 8080
