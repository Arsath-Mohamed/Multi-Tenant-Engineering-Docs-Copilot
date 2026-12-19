"""One-command CLI entrypoint (`python -m copilot` or `copilot`)."""

from __future__ import annotations

import argparse

import uvicorn

from copilot.config import get_settings, validate_security_settings


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Multi-Tenant Engineering Docs Copilot")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    validate_security_settings(get_settings())
    uvicorn.run("copilot.app:create_app", factory=True, host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
