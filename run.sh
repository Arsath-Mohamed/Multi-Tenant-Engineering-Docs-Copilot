#!/usr/bin/env bash
set -euo pipefail

PORT="${1:-8000}"

if [ ! -x ".venv/bin/python" ]; then
  echo "Creating virtual environment and installing dependencies..."
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -e ".[local,dev]"
fi

if [ ! -f ".env" ]; then
  echo "Generating fresh random local .env secrets..."
  .venv/bin/python -c "import secrets; open('.env', 'w', encoding='utf-8').write(f'AUTH_SECRET={secrets.token_urlsafe(48)}\nTENANT_PROVISIONING_KEY={secrets.token_urlsafe(32)}\nAUTO_SEED=false\n')"
fi

if [ "${SEED_DEMO:-0}" = "1" ]; then
  .venv/bin/python -m copilot.seed
fi

echo "Starting Multi-Tenant Engineering Docs Copilot at http://127.0.0.1:${PORT} ..."
exec .venv/bin/python -m copilot --host 127.0.0.1 --port "${PORT}"
