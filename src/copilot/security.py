"""Password hashing (PBKDF2-SHA256), constant-work verification, rate limiting, and JWT auth."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status

from copilot.config import Settings, get_settings

UserRole = Literal["admin", "engineer", "viewer"]
VisibilityTier = Literal["public", "internal", "restricted"]

_PBKDF2_ITERATIONS = 600_000


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Verified identity & tenant scope extracted from bearer token."""

    tenant_id: UUID
    tenant_slug: str
    user_id: UUID
    email: str
    display_name: str
    role: UserRole


def hash_password(password: str) -> str:
    """Hash password using salted PBKDF2-HMAC-SHA256 (600,000 iterations)."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(24))


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of password against PBKDF2-HMAC-SHA256 hash."""
    try:
        scheme, iter_str, salt_hex, digest_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def verify_password_constant_work(password: str, stored_hash: str | None) -> bool:
    """Always run full PBKDF2 work even when user does not exist to prevent timing enumeration."""
    target_hash = stored_hash if stored_hash else _DUMMY_PASSWORD_HASH
    matched = verify_password(password, target_hash)
    return bool(stored_hash) and matched


class LoginRateLimiter:
    """Thread-safe sliding-window login rate limiter and temporary account/IP lockout."""

    def __init__(
        self,
        max_attempts: int = 5,
        ip_max_attempts: int = 20,
        window_seconds: int = 300,
        lockout_seconds: int = 300,
    ) -> None:
        self.max_attempts = max_attempts
        self.ip_max_attempts = ip_max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self._lock = threading.Lock()
        self._account_failures: dict[str, deque[float]] = {}
        self._ip_failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    @staticmethod
    def _account_key(client_ip: str, tenant_slug: str, email: str) -> str:
        return f"acct:{client_ip}:{tenant_slug.lower()}:{email.lower()}"

    @staticmethod
    def _ip_key(client_ip: str) -> str:
        return f"ip:{client_ip}"

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def check_allowed(self, client_ip: str, tenant_slug: str, email: str) -> int | None:
        """Return Retry-After seconds if blocked, else None."""
        now = time.monotonic()
        acct_key = self._account_key(client_ip, tenant_slug, email)
        ip_key = self._ip_key(client_ip)
        with self._lock:
            for key in (acct_key, ip_key):
                until = self._locked_until.get(key)
                if until is not None:
                    if now < until:
                        return max(1, int(until - now) + 1)
                    self._locked_until.pop(key, None)
        return None

    def record_failure(self, client_ip: str, tenant_slug: str, email: str) -> None:
        """Record a failed login attempt and apply lockout if threshold exceeded."""
        now = time.monotonic()
        acct_key = self._account_key(client_ip, tenant_slug, email)
        ip_key = self._ip_key(client_ip)
        with self._lock:
            acct_q = self._account_failures.setdefault(acct_key, deque())
            self._prune(acct_q, now)
            acct_q.append(now)
            if len(acct_q) >= self.max_attempts:
                self._locked_until[acct_key] = now + self.lockout_seconds

            ip_q = self._ip_failures.setdefault(ip_key, deque())
            self._prune(ip_q, now)
            ip_q.append(now)
            if len(ip_q) >= self.ip_max_attempts:
                self._locked_until[ip_key] = now + self.lockout_seconds

    def record_success(self, client_ip: str, tenant_slug: str, email: str) -> None:
        """Clear failed login counters for account key after successful authentication."""
        acct_key = self._account_key(client_ip, tenant_slug, email)
        with self._lock:
            self._account_failures.pop(acct_key, None)
            self._locked_until.pop(acct_key, None)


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
    """Create a signed HS256 JWT encoding tenant_id, user_id, and role."""
    if not secret or len(secret) < 32:
        raise ValueError("JWT signing secret must be at least 32 characters")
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
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server authentication secret is not configured",
        )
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


def get_tenant_context(request: Request) -> TenantContext:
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


def require_provisioning_key(request: Request) -> None:
    """Require valid X-Provisioning-Key header; fail closed if provisioning key is unconfigured."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    configured = (settings.tenant_provisioning_key or "").strip()
    if len(configured) < 16:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant self-provisioning is disabled; TENANT_PROVISIONING_KEY is not configured.",
        )
    provided = request.headers.get("X-Provisioning-Key", "")
    if not provided or not hmac.compare_digest(provided.encode("utf-8"), configured.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Provisioning-Key",
        )
