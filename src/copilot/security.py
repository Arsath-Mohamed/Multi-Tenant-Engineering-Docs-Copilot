"""HMAC-SHA256 JWT authentication and multi-tenant request context."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status

from copilot.config import Settings, get_settings

UserRole = Literal["admin", "engineer", "viewer"]
VisibilityTier = Literal["public", "internal", "restricted"]


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Verified identity & tenant scope extracted from bearer token."""

    tenant_id: UUID
    tenant_slug: str
    user_id: UUID
    email: str
    display_name: str
    role: UserRole


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_access_token(
    context: TenantContext,
    secret: str,
    ttl_seconds: int = 86400,
) -> str:
    """Create a signed HS256 JWT encoding tenant_id and user role."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(context.user_id),
        "tenant_id": str(context.tenant_id),
        "tenant_slug": context.tenant_slug,
        "email": context.email,
        "display_name": context.display_name,
        "role": context.role,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str, secret: str) -> TenantContext:
    """Verify HS256 signature and expiration and return TenantContext."""
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed bearer token")

    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer token encoding",
        ) from exc

    if header.get("alg") != "HS256" or not hmac.compare_digest(expected_sig, actual_sig):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token signature",
        )

    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
        )

    role = payload.get("role")
    if role not in ("admin", "engineer", "viewer"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid role claim",
        )

    try:
        return TenantContext(
            tenant_id=UUID(payload["tenant_id"]),
            tenant_slug=str(payload["tenant_slug"]),
            user_id=UUID(payload["sub"]),
            email=str(payload["email"]),
            display_name=str(payload.get("display_name", payload["email"])),
            role=role,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incomplete token claims",
        ) from exc


def get_tenant_context(
    request: Request,
) -> TenantContext:
    """FastAPI dependency extracting verified TenantContext from Bearer JWT."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        return decode_access_token(token, settings.auth_secret)

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing Authorization Bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_roles(*allowed_roles: UserRole):
    """Return a FastAPI dependency enforcing minimum role membership."""

    def _checker(ctx: TenantContext = Depends(get_tenant_context)) -> TenantContext:
        if ctx.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{ctx.role}' lacks permission; required one of {list(allowed_roles)}",
            )
        return ctx

    return _checker
