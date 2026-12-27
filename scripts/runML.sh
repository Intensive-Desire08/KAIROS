#!/bin/bash
# ============================================================================
# KAIROS - Interactive ML Threat Detection Runner
# ============================================================================

cd "$(dirname "$0")/.."

echo "====================================================================="
echo "  Starting KAIROS ML Threat Detection Test Bench..."
echo "====================================================================="

if [ -f "./python/.venv/bin/python" ]; then
    PYTHON_EXEC="./python/.venv/bin/python"
elif [ -f "./python/.venv/Scripts/python.exe" ]; then
    PYTHON_EXEC="./python/.venv/Scripts/python.exe"
else
    PYTHON_EXEC="python3"
fi

# Only install dependencies from python/requirements.txt if a required package is missing
if ! "$PYTHON_EXEC" -c "import fastapi, uvicorn, sklearn, xgboost, pandas, numpy, joblib, pydantic, loguru" >/dev/null 2>&1; then
    echo "[Info] Missing ML dependencies. Installing from python/requirements.txt..."
    "$PYTHON_EXEC" -m pip install -r python/requirements.txt || \
        echo "[Warn] Could not install dependencies. Check internet connection."
fi

# Check model load without looping pip install; surface exact error if it fails
if ! "$PYTHON_EXEC" -c "import sys; sys.path.insert(0,'python'); from ml_service.model import model_state; model_state.load(); ok = model_state.model_loaded and model_state.xgb_loaded; print('[Warn] Model load issue:', model_state.load_error) if not ok else None; sys.exit(0 if ok else 1)"; then
    echo "[Hint] Models failed to load cleanly. Use option [6] in the CLI to retrain for this environment."
fi

"$PYTHON_EXEC" python/ml_menu.py
