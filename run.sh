#!/usr/bin/env bash
set -euo pipefail

PORT="${1:-8000}"

if [ ! -x ".venv/bin/python" ]; then
  echo "Creating virtual environment and installing dependencies..."
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -e ".[local,dev]"
fi

echo "Starting Multi-Tenant Engineering Docs Copilot at http://127.0.0.1:${PORT} ..."
exec .venv/bin/python -m copilot --host 127.0.0.1 --port "${PORT}"
