"""Password hashing (PBKDF2-SHA256), constant-work verification, DB-backed rate limiter, and live-checked JWT auth."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Literal
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status

from copilot.config import Settings, get_settings

if TYPE_CHECKING:
    from copilot.db import DatabaseManager

UserRole = Literal["admin", "engineer", "viewer"]
VisibilityTier = Literal["public", "internal", "restricted"]

_PBKDF2_ITERATIONS = 600_000


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Verified identity & tenant scope confirmed against both JWT and live PostgreSQL state."""

    tenant_id: UUID
    tenant_slug: str
    user_id: UUID
    email: str
    display_name: str
    role: UserRole
    jti: UUID | None = None
    token_version: int = 1
    expires_at: int = 0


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


class PostgresLoginRateLimiter:
    """Bounded, DB-persisted 3-tier rate limiter (pair, IP, and distributed account)."""

    def __init__(
        self,
        db: DatabaseManager,
        max_attempts: int = 5,
        ip_max_attempts: int = 50,
        distributed_attempts: int = 20,
        distributed_min_ips: int = 4,
        window_seconds: int = 300,
        lockout_seconds: int = 300,
        max_entries: int = 10_000,
    ) -> None:
        self.db = db
        self.max_attempts = max_attempts
        self.ip_max_attempts = ip_max_attempts
        self.distributed_attempts = distributed_attempts
        self.distributed_min_ips = distributed_min_ips
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.max_entries = max_entries

    @staticmethod
    def _hash_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    @classmethod
    def _pair_key(cls, tenant_slug: str, email: str, client_ip: str) -> str:
        return cls._hash_key(f"pair:{tenant_slug.lower()}:{email.lower()}:{client_ip}")

    @classmethod
    def _account_key(cls, tenant_slug: str, email: str) -> str:
        return cls._hash_key(f"acct:{tenant_slug.lower()}:{email.lower()}")

    @classmethod
    def _ip_key(cls, client_ip: str) -> str:
        return cls._hash_key(f"ip:{client_ip}")

    @classmethod
    def _trust_key(cls, tenant_slug: str, email: str, client_ip: str) -> str:
        return cls._hash_key(f"trust:{tenant_slug.lower()}:{email.lower()}:{client_ip}")

    def check_allowed(self, client_ip: str, tenant_slug: str, email: str) -> int | None:
        """Return Retry-After seconds if caller is locked out, preventing stranger DoS across IPs."""
        pair_key = self._pair_key(tenant_slug, email, client_ip)
        ip_key = self._ip_key(client_ip)
        dist_key = self._account_key(tenant_slug, email)
        trust_key = self._trust_key(tenant_slug, email, client_ip)
        now = datetime.now(UTC)
        with self.db.auth_connection() as conn:
            rows = conn.execute(
                """
                SELECT key_hash, scope, locked_until, updated_at
                FROM login_attempts
                WHERE key_hash = ANY(%s)
                """,
                ([pair_key, ip_key, dist_key, trust_key],),
            ).fetchall()
        if not rows:
            return None

        by_key = {r["key_hash"]: r for r in rows}
        is_trusted_ip = False
        trust_row = by_key.get(trust_key)
        if trust_row is not None and trust_row["updated_at"] >= now - timedelta(days=7):
            is_trusted_ip = True

        active_until: list[datetime] = []
        for k in (pair_key, ip_key):
            row = by_key.get(k)
            if row and row["locked_until"] is not None and row["locked_until"] > now:
                active_until.append(row["locked_until"])

        dist_row = by_key.get(dist_key)
        if (
            not is_trusted_ip
            and dist_row is not None
            and dist_row["locked_until"] is not None
            and dist_row["locked_until"] > now
        ):
            active_until.append(dist_row["locked_until"])

        if not active_until:
            return None
        max_until = max(active_until)
        delta = int((max_until - now).total_seconds()) + 1
        return max(1, delta)

    def _upsert_failure(
        self,
        conn,
        key_hash: str,
        scope: str,
        limit: int,
        now: datetime,
    ) -> None:
        row = conn.execute(
            """
            SELECT fail_count, window_start
            FROM login_attempts
            WHERE key_hash = %s
            FOR UPDATE
            """,
            (key_hash,),
        ).fetchone()
        window_cutoff = now - timedelta(seconds=self.window_seconds)
        if row is None or row["window_start"] < window_cutoff:
            new_count = 1
            window_start = now
        else:
            new_count = int(row["fail_count"]) + 1
            window_start = row["window_start"]

        locked_until = (
            now + timedelta(seconds=self.lockout_seconds) if new_count >= limit else None
        )
        conn.execute(
            """
            INSERT INTO login_attempts (key_hash, scope, fail_count, window_start, locked_until, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (key_hash) DO UPDATE SET
                fail_count = EXCLUDED.fail_count,
                window_start = EXCLUDED.window_start,
                locked_until = EXCLUDED.locked_until,
                updated_at = EXCLUDED.updated_at
            """,
            (key_hash, scope, new_count, window_start, locked_until, now),
        )

    def _upsert_distributed_failure(
        self,
        conn,
        dist_key: str,
        ip_hash: str,
        now: datetime,
    ) -> None:
        row = conn.execute(
            """
            SELECT fail_count, window_start, meta
            FROM login_attempts
            WHERE key_hash = %s
            FOR UPDATE
            """,
            (dist_key,),
        ).fetchone()
        window_cutoff = now - timedelta(seconds=self.window_seconds)
        if row is None or row["window_start"] < window_cutoff:
            new_count = 1
            window_start = now
            ips = [ip_hash]
        else:
            new_count = int(row["fail_count"]) + 1
            window_start = row["window_start"]
            raw_ips = (row["meta"] or {}).get("ips", [])
            ips = list(raw_ips) if isinstance(raw_ips, list) else []
            if ip_hash not in ips and len(ips) < 32:
                ips.append(ip_hash)

        is_distributed_attack = (
            new_count >= self.distributed_attempts and len(ips) >= self.distributed_min_ips
        )
        locked_until = (
            now + timedelta(seconds=self.lockout_seconds) if is_distributed_attack else None
        )
        conn.execute(
            """
            INSERT INTO login_attempts (key_hash, scope, fail_count, window_start, locked_until, meta, updated_at)
            VALUES (%s, 'account_dist', %s, %s, %s, %s::jsonb, %s)
            ON CONFLICT (key_hash) DO UPDATE SET
                fail_count = EXCLUDED.fail_count,
                window_start = EXCLUDED.window_start,
                locked_until = EXCLUDED.locked_until,
                meta = EXCLUDED.meta,
                updated_at = EXCLUDED.updated_at
            """,
            (dist_key, new_count, window_start, locked_until, json.dumps({"ips": ips}), now),
        )

    def _prune_bounded(self, conn, now: datetime) -> None:
        stale_cutoff = now - timedelta(seconds=max(self.window_seconds, self.lockout_seconds) * 2)
        trust_cutoff = now - timedelta(days=7)
        conn.execute(
            """
            DELETE FROM login_attempts
            WHERE (scope <> 'trusted' AND updated_at < %s)
               OR (scope = 'trusted' AND updated_at < %s)
            """,
            (stale_cutoff, trust_cutoff),
        )
        cnt_row = conn.execute("SELECT count(*) AS cnt FROM login_attempts").fetchone()
        cnt = int(cnt_row["cnt"]) if cnt_row else 0
        if cnt > self.max_entries:
            overflow = cnt - self.max_entries
            conn.execute(
                """
                DELETE FROM login_attempts
                WHERE key_hash IN (
                    SELECT key_hash FROM login_attempts ORDER BY updated_at ASC LIMIT %s
                )
                """,
                (overflow,),
            )

    def record_failure(self, client_ip: str, tenant_slug: str, email: str) -> None:
        """Record a failed login attempt for (account, ip), ip, and distributed account tracking."""
        now = datetime.now(UTC)
        pair_key = self._pair_key(tenant_slug, email, client_ip)
        ip_key = self._ip_key(client_ip)
        dist_key = self._account_key(tenant_slug, email)
        with self.db.auth_connection() as conn:
            self._upsert_failure(conn, pair_key, "pair", self.max_attempts, now)
            self._upsert_failure(conn, ip_key, "ip", self.ip_max_attempts, now)
            self._upsert_distributed_failure(conn, dist_key, ip_key[:16], now)
            self._prune_bounded(conn, now)

    def record_success(self, client_ip: str, tenant_slug: str, email: str) -> None:
        """Clear pair failure counter and record known-good IP for distributed DoS shield."""
        now = datetime.now(UTC)
        pair_key = self._pair_key(tenant_slug, email, client_ip)
        trust_key = self._trust_key(tenant_slug, email, client_ip)
        with self.db.auth_connection() as conn:
            conn.execute("DELETE FROM login_attempts WHERE key_hash = %s", (pair_key,))
            conn.execute(
                """
                INSERT INTO login_attempts (key_hash, scope, fail_count, window_start, locked_until, updated_at)
                VALUES (%s, 'trusted', 0, %s, NULL, %s)
                ON CONFLICT (key_hash) DO UPDATE SET updated_at = EXCLUDED.updated_at
                """,
                (trust_key, now, now),
            )
            self._prune_bounded(conn, now)

    def reset_all(self) -> None:
        """Clear all rate-limit rows (used by test fixtures)."""
        with self.db.auth_connection() as conn:
            conn.execute("DELETE FROM login_attempts")


class PostgresUploadRateLimiter:
    """Bounded, DB-persisted per-user upload/ingest rate limiter across workers."""

    def __init__(
        self,
        db: DatabaseManager,
        max_per_minute: int = 60,
        window_seconds: int = 60,
        max_entries: int = 10_000,
    ) -> None:
        self.db = db
        self.max_per_minute = max_per_minute
        self.window_seconds = window_seconds
        self.max_entries = max_entries

    @staticmethod
    def _bucket_key(tenant_id: UUID, user_id: UUID) -> str:
        return hashlib.sha256(f"upload:{tenant_id}:{user_id}".encode()).hexdigest()

    def check_and_record(self, tenant_id: UUID, user_id: UUID) -> int | None:
        """Record an upload attempt; return Retry-After seconds if rate exceeded."""
        if self.max_per_minute <= 0:
            return None
        now = datetime.now(UTC)
        key_hash = self._bucket_key(tenant_id, user_id)
        cutoff = now - timedelta(seconds=self.window_seconds)
        with self.db.auth_connection() as conn:
            row = conn.execute(
                """
                SELECT fail_count, window_start
                FROM login_attempts
                WHERE key_hash = %s
                FOR UPDATE
                """,
                (key_hash,),
            ).fetchone()
            if row is None or row["window_start"] < cutoff:
                new_cnt = 1
                win_start = now
            else:
                new_cnt = int(row["fail_count"]) + 1
                win_start = row["window_start"]

            if new_cnt > self.max_per_minute:
                retry_sec = max(1, int((win_start + timedelta(seconds=self.window_seconds) - now).total_seconds()) + 1)
                return retry_sec

            conn.execute(
                """
                INSERT INTO login_attempts (key_hash, scope, fail_count, window_start, locked_until, updated_at)
                VALUES (%s, 'upload', %s, %s, NULL, %s)
                ON CONFLICT (key_hash) DO UPDATE SET
                    fail_count = EXCLUDED.fail_count,
                    window_start = EXCLUDED.window_start,
                    updated_at = EXCLUDED.updated_at
                """,
                (key_hash, new_cnt, win_start, now),
            )
            return None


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
    """Create a signed HS256 JWT encoding tenant_id, user_id, role, jti, and token_version."""
    if not secret or len(secret) < 32:
        raise ValueError("JWT signing secret must be at least 32 characters")
    now = int(time.time())
    jti = context.jti or uuid.uuid4()
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(context.user_id),
        "tenant_id": str(context.tenant_id),
        "tenant_slug": context.tenant_slug,
        "email": context.email,
        "display_name": context.display_name,
        "role": context.role,
        "jti": str(jti),
        "ver": context.token_version,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str, secret: str) -> TenantContext:
    """Verify HS256 signature, JSON object structure, and expiration."""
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

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer token structure",
        )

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
        jti_raw = payload.get("jti")
        jti_val = UUID(str(jti_raw)) if jti_raw else None
        ver_val = int(payload.get("ver", 1))
        return TenantContext(
            tenant_id=UUID(str(payload["tenant_id"])),
            tenant_slug=str(payload["tenant_slug"]),
            user_id=UUID(str(payload["sub"])),
            email=str(payload["email"]),
            display_name=str(payload.get("display_name", payload["email"])),
            role=role,
            jti=jti_val,
            token_version=ver_val,
            expires_at=exp,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incomplete token claims",
        ) from exc


def get_tenant_context(request: Request) -> TenantContext:
    """Decode Bearer JWT and verify live DB user active status, role, token_version, and revocation."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    decoded = decode_access_token(auth_header[7:].strip(), settings.auth_secret)
    if decoded.jti is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing jti claim",
        )

    db: DatabaseManager = request.app.state.db
    with db.auth_connection() as conn:
        row = conn.execute(
            "SELECT role, is_active, token_version, is_revoked, email, display_name, tenant_slug "
            "FROM auth_verify_session_user(%s, %s, %s)",
            (decoded.tenant_id, decoded.user_id, decoded.jti),
        ).fetchone()

    if row is None or not row["is_active"] or row["is_revoked"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is inactive or revoked",
        )

    if int(row["token_version"]) != decoded.token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token superseded by password or role update",
        )

    live_role = row["role"]
    if live_role not in ("admin", "engineer", "viewer"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid active role",
        )

    return TenantContext(
        tenant_id=decoded.tenant_id,
        tenant_slug=str(row["tenant_slug"]),
        user_id=decoded.user_id,
        email=str(row["email"]),
        display_name=str(row["display_name"]),
        role=live_role,
        jti=decoded.jti,
        token_version=int(row["token_version"]),
        expires_at=decoded.expires_at,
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
