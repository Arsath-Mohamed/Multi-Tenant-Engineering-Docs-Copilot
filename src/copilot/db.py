"""PostgreSQL database manager, migrations, and transaction-scoped RLS connections."""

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


def _build_app_dsn(admin_dsn: str, app_user: str, app_password: str) -> str:
    """Derive a non-superuser connection string from an admin Postgres DSN."""
    parsed = urlparse(admin_dsn)
    host = parsed.hostname or "127.0.0.1"
    port = f":{parsed.port}" if parsed.port else ""
    netloc = f"{app_user}:{app_password}@{host}{port}"
    return urlunparse(parsed._replace(netloc=netloc))


def _configure_pgvector(conn: psycopg.Connection) -> None:
    """Register pgvector adapter on newly opened pooled connections."""
    register_vector(conn)


class DatabaseManager:
    """Manages Postgres lifecycle (external or embedded), migrations, and RLS pools."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._embedded_server = None
        self.admin_dsn: str = settings.database_url
        self.app_dsn: str = settings.database_app_url
        self._effective_app_password: str = settings.app_db_password
        self._app_pool: ConnectionPool | None = None
        self._initialized = False

    def start(self) -> None:
        """Validate secrets, start Postgres if embedded, migrate schema, and open RLS pool."""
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
            # Generate an ephemeral cryptographic password per boot if not explicitly configured
            self._effective_app_password = secrets.token_urlsafe(24)

        if not self.app_dsn:
            self.app_dsn = _build_app_dsn(
                self.admin_dsn,
                self.settings.app_db_user,
                self._effective_app_password,
            )

        self._run_migrations_and_roles()
        self._app_pool = ConnectionPool(
            conninfo=self.app_dsn,
            min_size=1,
            max_size=12,
            open=True,
            configure=_configure_pgvector,
            kwargs={"row_factory": dict_row},
        )
        self._initialized = True
        logger.info("DatabaseManager initialized (RLS pool active as %s)", self.settings.app_db_user)

    def close(self) -> None:
        """Close connection pool and stop embedded Postgres if managed by this instance."""
        if self._app_pool is not None:
            self._app_pool.close()
            self._app_pool = None
        if self._embedded_server is not None:
            self._embedded_server.cleanup()
            self._embedded_server = None
        self._initialized = False

    def _run_migrations_and_roles(self) -> None:
        init_sql = (SQL_DIR / "001_init.sql").read_text(encoding="utf-8")
        rls_sql = (SQL_DIR / "002_rls.sql").read_text(encoding="utf-8")

        role_name = self.settings.app_db_user
        role_pw = self._effective_app_password

        with psycopg.connect(self.admin_dsn, autocommit=True) as conn:
            conn.execute(init_sql)

            exists = conn.execute(
                "SELECT 1 FROM pg_roles WHERE rolname = %s",
                (role_name,),
            ).fetchone()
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

            conn.execute(rls_sql)

    @contextmanager
    def admin_connection(self) -> Iterator[psycopg.Connection]:
        """Yield an admin connection ONLY for bootstrap (login verification, provisioning, migrations)."""
        if not self._initialized:
            self.start()
        with psycopg.connect(self.admin_dsn, row_factory=dict_row) as conn:
            register_vector(conn)
            yield conn

    @contextmanager
    def raw_app_connection(self) -> Iterator[psycopg.Connection]:
        """Yield an app connection WITHOUT setting tenant context (used for fail-closed tests)."""
        if not self._initialized or self._app_pool is None:
            self.start()
        assert self._app_pool is not None
        with self._app_pool.connection() as conn, conn.transaction():
            yield conn

    @contextmanager
    def tenant_connection(self, ctx: TenantContext) -> Iterator[psycopg.Connection]:
        """Yield a pooled app connection bound to TenantContext via transaction-local GUCs."""
        if not self._initialized or self._app_pool is None:
            self.start()
        assert self._app_pool is not None
        with self._app_pool.connection() as conn, conn.transaction():
            conn.execute(
                "SELECT set_config('app.current_tenant_id', %s, true), "
                "set_config('app.current_user_id', %s, true), "
                "set_config('app.current_user_role', %s, true)",
                (str(ctx.tenant_id), str(ctx.user_id), ctx.role),
            )
            yield conn

    def verify_rls_role(self) -> dict[str, object]:
        """Inspect PostgreSQL role privileges & RLS enforcement metadata."""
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
