#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo "====================================================================="
echo "  Starting KAIROS Gateway Test Bench..."
echo "====================================================================="
node scripts/gateway_cli.js
