@echo off
REM ============================================================================
REM KAIROS - Interactive ML Threat Detection Runner
REM ============================================================================

cd /d "%~dp0\.."

echo =====================================================================
echo   Starting KAIROS ML Threat Detection Test Bench...
echo =====================================================================

IF EXIST "python\.venv\Scripts\python.exe" (
    SET PYTHON_EXEC=python\.venv\Scripts\python.exe
) ELSE (
    SET PYTHON_EXEC=python
)

REM Start ML FastAPI service on :5000 if not already listening
powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 http://127.0.0.1:5000/health | Out-Null; exit 0 } catch { exit 1 }"
IF ERRORLEVEL 1 (
    echo [Info] Starting ML Threat Detection Service on port 5000...
    start "KAIROS ML Service" /MIN %PYTHON_EXEC% python\main.py
    timeout /t 3 /nobreak >nul
) ELSE (
    echo [Info] ML Service already listening on port 5000.
)

%PYTHON_EXEC% python\ml_menu.py
if errorlevel 1 (
    pause
)
