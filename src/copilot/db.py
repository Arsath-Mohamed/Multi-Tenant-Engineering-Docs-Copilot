"""PostgreSQL database manager, versioned migrations, least-privilege pools, and RLS connections."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import psycopg
from pgvector.psycopg import register_vector
from psycopg import sql
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from copilot.config import Settings, validate_security_settings
from copilot.security import TenantContext

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SQL_DIR = PROJECT_ROOT / "sql"


def _build_role_dsn(admin_dsn: str, role_user: str, role_password: str) -> str:
    """Derive a non-superuser connection string from a bootstrap Postgres DSN."""
    parsed = urlparse(admin_dsn)
    host = parsed.hostname or "127.0.0.1"
    port = f":{parsed.port}" if parsed.port else ""
    netloc = f"{role_user}:{role_password}@{host}{port}"
    return urlunparse(parsed._replace(netloc=netloc))


def _configure_pgvector(conn: psycopg.Connection) -> None:
    """Register pgvector adapter on newly opened pooled connections."""
    register_vector(conn)


class DatabaseManager:
    """Manages Postgres lifecycle, forward migrations, and separate app/auth non-superuser pools."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._embedded_server = None
        self.admin_dsn: str = settings.database_url
        self.app_dsn: str = settings.database_app_url
        self.auth_dsn: str = settings.database_auth_url
        self._effective_app_password: str = settings.app_db_password
        self._effective_auth_password: str = settings.auth_db_password
        self._app_pool: ConnectionPool | None = None
        self._auth_pool: ConnectionPool | None = None
        self._initialized = False

    def start(self) -> None:
        """Validate settings, start Postgres if embedded, run migrations, and open pools."""
        if self._initialized:
            return

        validate_security_settings(self.settings)

        if not self.admin_dsn:
            import embedded_postgres

            pg_dir = Path(self.settings.embedded_pg_dir).resolve()
            logger.info("Booting embedded PostgreSQL at %s", pg_dir)
            self._embedded_server = embedded_postgres.get_server(pg_dir, cleanup_mode="stop")
            self.admin_dsn = self._embedded_server.get_uri()

        if not self._effective_app_password:
            self._effective_app_password = secrets.token_urlsafe(24)
        if not self._effective_auth_password:
            self._effective_auth_password = secrets.token_urlsafe(24)

        if not self.app_dsn:
            self.app_dsn = _build_role_dsn(
                self.admin_dsn,
                self.settings.app_db_user,
                self._effective_app_password,
            )
        if not self.auth_dsn:
            self.auth_dsn = _build_role_dsn(
                self.admin_dsn,
                self.settings.auth_db_user,
                self._effective_auth_password,
            )

        self._run_migrations_and_roles()

        pool_session_opts = (
            "-c lock_timeout=5000 "
            "-c statement_timeout=30000 "
            "-c idle_in_transaction_session_timeout=15000"
        )
        self._app_pool = ConnectionPool(
            conninfo=self.app_dsn,
            min_size=2,
            max_size=24,
            open=True,
            timeout=15.0,
            max_lifetime=1800.0,
            max_idle=300.0,
            reconnect_timeout=30.0,
            configure=_configure_pgvector,
            kwargs={"row_factory": dict_row, "options": pool_session_opts},
        )
        self._auth_pool = ConnectionPool(
            conninfo=self.auth_dsn,
            min_size=2,
            max_size=24,
            open=True,
            timeout=15.0,
            max_lifetime=1800.0,
            max_idle=300.0,
            reconnect_timeout=30.0,
            kwargs={"row_factory": dict_row, "options": pool_session_opts},
        )
        self._initialized = True
        logger.info(
            "DatabaseManager initialized (app role=%s, auth role=%s)",
            self.settings.app_db_user,
            self.settings.auth_db_user,
        )

    def close(self) -> None:
        """Close connection pools and stop embedded Postgres if managed by this instance."""
        if self._app_pool is not None:
            self._app_pool.close()
            self._app_pool = None
        if self._auth_pool is not None:
            self._auth_pool.close()
            self._auth_pool = None
        if self._embedded_server is not None:
            self._embedded_server.cleanup()
            self._embedded_server = None
        self._initialized = False

    def _ensure_role(self, conn: psycopg.Connection, role_name: str, role_pw: str) -> None:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,)).fetchone()
        if exists is None:
            conn.execute(
                sql.SQL(
                    "CREATE ROLE {} WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
                ).format(sql.Identifier(role_name), sql.Literal(role_pw))
            )
        else:
            conn.execute(
                sql.SQL(
                    "ALTER ROLE {} WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
                ).format(sql.Identifier(role_name), sql.Literal(role_pw))
            )

    def _run_migrations_and_roles(self) -> None:
        init_sql = (SQL_DIR / "001_init.sql").read_text(encoding="utf-8")
        mig_sql = (SQL_DIR / "002_migrations.sql").read_text(encoding="utf-8")
        rls_sql = (SQL_DIR / "003_rls.sql").read_text(encoding="utf-8")

        with psycopg.connect(self.admin_dsn, autocommit=True) as conn:
            conn.execute("SELECT pg_advisory_lock(hashtextextended('copilot_schema_migration_v3', 0))")
            try:
                conn.execute(init_sql)
                conn.execute(mig_sql)

                self._ensure_role(conn, self.settings.app_db_user, self._effective_app_password)
                self._ensure_role(conn, self.settings.auth_db_user, self._effective_auth_password)

                conn.execute(rls_sql)
                for version in ("001_init", "002_migrations", "003_rls"):
                    conn.execute(
                        "INSERT INTO schema_migrations (version) VALUES (%s) ON CONFLICT (version) DO NOTHING",
                        (version,),
                    )
            finally:
                conn.execute("SELECT pg_advisory_unlock(hashtextextended('copilot_schema_migration_v3', 0))")

    @contextmanager
    def admin_connection(self) -> Iterator[psycopg.Connection]:
        """Bootstrap/CLI-only connection (for tests and explicit CLI seeding, never HTTP routes)."""
        if not self._initialized:
            self.start()
        with psycopg.connect(self.admin_dsn, row_factory=dict_row) as conn:
            register_vector(conn)
            yield conn

    @contextmanager
    def _borrow(self, pool: ConnectionPool) -> Iterator[psycopg.Connection]:
        retrying = False
        with pool.connection(timeout=15.0) as conn:
            try:
                ConnectionPool.check_connection(conn)
            except psycopg.Error:
                retrying = True
            if not retrying:
                with conn.transaction():
                    yield conn
                return
        # Sweep all remaining dead sockets cleanly before acquiring replacement
        pool.check()
        with pool.connection(timeout=15.0) as fresh_conn, fresh_conn.transaction():
            yield fresh_conn

    @contextmanager
    def auth_connection(self) -> Iterator[psycopg.Connection]:
        """Yield a pooled non-superuser copilot_auth connection for login/session/rate-limit ops."""
        if not self._initialized or self._auth_pool is None:
            self.start()
        if self._auth_pool is None:
            raise RuntimeError("Auth connection pool is not initialized")
        with self._borrow(self._auth_pool) as conn:
            yield conn

    @contextmanager
    def raw_app_connection(self) -> Iterator[psycopg.Connection]:
        """Yield a copilot_app connection WITHOUT tenant context (fail-closed verification)."""
        if not self._initialized or self._app_pool is None:
            self.start()
        if self._app_pool is None:
            raise RuntimeError("App connection pool is not initialized")
        with self._borrow(self._app_pool) as conn:
            yield conn

    @contextmanager
    def tenant_connection(self, ctx: TenantContext) -> Iterator[psycopg.Connection]:
        """Yield a pooled copilot_app connection bound to TenantContext via transaction-local GUCs."""
        if not self._initialized or self._app_pool is None:
            self.start()
        if self._app_pool is None:
            raise RuntimeError("App connection pool is not initialized")
        with self._borrow(self._app_pool) as conn:
            conn.execute(
                "SELECT set_config('app.current_tenant_id', %s, true), "
                "set_config('app.current_user_id', %s, true), "
                "set_config('app.current_user_role', %s, true)",
                (str(ctx.tenant_id), str(ctx.user_id), ctx.role),
            )
            yield conn

    def verify_rls_role(self) -> dict[str, object]:
        """Inspect PostgreSQL role privileges & RLS enforcement metadata via non-superuser app role."""
        with self.raw_app_connection() as conn:
            role_row = conn.execute(
                """
                SELECT current_user AS role_name,
                       rolsuper AS is_superuser,
                       rolbypassrls AS bypass_rls
                FROM pg_roles
                WHERE rolname = current_user
                """
            ).fetchone()
            policies = conn.execute(
                """
                SELECT tablename, relrowsecurity, relforcerowsecurity
                FROM pg_tables t
                JOIN pg_class c ON c.relname = t.tablename
                JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = t.schemaname
                WHERE t.schemaname = 'public'
                  AND t.tablename IN (
                    'tenants', 'users', 'documents', 'document_chunks',
                    'chat_sessions', 'chat_messages', 'audit_logs', 'eval_runs'
                  )
                ORDER BY tablename
                """
            ).fetchall()
            return {
                "role": dict(role_row) if role_row else {},
                "tables": [dict(p) for p in policies],
            }
