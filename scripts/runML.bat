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

REM Only install dependencies from python\requirements.txt if a required package is missing
%PYTHON_EXEC% -c "import fastapi, uvicorn, sklearn, xgboost, pandas, numpy, joblib, pydantic, loguru" >nul 2>&1
IF ERRORLEVEL 1 (
    echo [Info] Missing ML dependencies. Installing from python\requirements.txt...
    %PYTHON_EXEC% -m pip install -r python\requirements.txt
    IF ERRORLEVEL 1 (
        echo [Warn] Could not install dependencies. Check internet connection.
    )
)

REM Check model load without looping pip install; surface exact error if it fails
%PYTHON_EXEC% -c "import sys; sys.path.insert(0,'python'); from ml_service.model import model_state; model_state.load(); ok = model_state.model_loaded and model_state.xgb_loaded; print('[Warn] Model load issue:', model_state.load_error) if not ok else None; sys.exit(0 if ok else 1)"
IF ERRORLEVEL 1 (
    echo [Hint] Models failed to load cleanly. Use option [6] in the CLI to retrain for this environment.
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
