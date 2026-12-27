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

# Auto-sync dependencies from python/requirements.txt only if imports or model load fail
if ! "$PYTHON_EXEC" -c "import sys, fastapi, uvicorn, sklearn, xgboost, pandas, numpy, joblib, pydantic, loguru; sys.path.insert(0,'python'); from ml_service.model import model_state; model_state.load(); sys.exit(0 if (model_state.model_loaded and model_state.xgb_loaded) else 1)" >/dev/null 2>&1; then
    echo "[Info] Installing/updating ML dependencies from python/requirements.txt..."
    "$PYTHON_EXEC" -m pip install --upgrade -r python/requirements.txt || \
        echo "[Warn] Could not install/update dependencies. Check internet connection or run option [6] in the CLI to retrain locally."
fi

"$PYTHON_EXEC" python/ml_menu.py
