"""One-command CLI entrypoint (`python -m copilot` or `copilot`)."""

from __future__ import annotations

import argparse

import uvicorn

from copilot.config import get_settings, validate_security_settings


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Multi-Tenant Engineering Docs Copilot")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--reload", action="store_true")
    parser.add_argument("--ssl-keyfile", default=None)
    parser.add_argument("--ssl-certfile", default=None)
    args = parser.parse_args()

    settings = get_settings()
    validate_security_settings(settings, workers=args.workers)

    # Keep Uvicorn proxy_headers=False so request.client.host remains the real TCP peer;
    # FastAPI _client_ip / _is_https_request handle TRUST_PROXY_HEADERS + TRUSTED_PROXY_CIDRS.
    run_kwargs: dict[str, object] = {
        "host": args.host,
        "port": args.port,
        "reload": args.reload,
        "proxy_headers": False,
        "factory": True,
    }
    if args.workers > 1:
        run_kwargs["workers"] = args.workers
    if args.ssl_keyfile:
        run_kwargs["ssl_keyfile"] = args.ssl_keyfile
    if args.ssl_certfile:
        run_kwargs["ssl_certfile"] = args.ssl_certfile

    uvicorn.run("copilot.app:create_app", **run_kwargs)


if __name__ == "__main__":
    main()
