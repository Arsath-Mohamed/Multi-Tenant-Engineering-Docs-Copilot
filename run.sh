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
  echo "Generating fresh random local .env secrets (0600 permissions)..."
  umask 077
  .venv/bin/python -c "import os, secrets; fd = os.open('.env', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, f'AUTH_SECRET={secrets.token_urlsafe(48)}\nTENANT_PROVISIONING_KEY={secrets.token_urlsafe(32)}\nAUTO_SEED=false\n'.encode('utf-8')); os.close(fd)"
  chmod 600 .env
fi

if [ "${SEED_DEMO:-0}" = "1" ]; then
  .venv/bin/python -m copilot.seed
fi

echo "Starting Multi-Tenant Engineering Docs Copilot at http://127.0.0.1:${PORT} ..."
exec .venv/bin/python -m copilot --host 127.0.0.1 --port "${PORT}"
