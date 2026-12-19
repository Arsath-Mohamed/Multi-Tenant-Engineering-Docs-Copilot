-- 002_rls.sql: Fail-closed PostgreSQL Row-Level Security policies & immutable audit log controls.
-- Assumes non-superuser role `copilot_app` exists.

CREATE OR REPLACE FUNCTION app_current_tenant_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app_current_user_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_user_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app_current_user_role() RETURNS TEXT
LANGUAGE sql STABLE AS $$
    SELECT coalesce(NULLIF(current_setting('app.current_user_role', true), ''), 'none');
$$;

CREATE OR REPLACE FUNCTION app_can_read_tier(doc_tier TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
    SELECT CASE app_current_user_role()
        WHEN 'admin' THEN doc_tier IN ('public', 'internal', 'restricted')
        WHEN 'engineer' THEN doc_tier IN ('public', 'internal')
        WHEN 'viewer' THEN doc_tier = 'public'
        ELSE false
    END;
$$;

-- Least-privilege DML grants for the non-superuser application role
GRANT USAGE ON SCHEMA public TO copilot_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenants,
    users,
    documents,
    document_chunks,
    chat_sessions,
    chat_messages,
    eval_runs
TO copilot_app;

-- Append-only privileges on audit_logs (never allow UPDATE, DELETE, or TRUNCATE)
REVOKE ALL ON audit_logs FROM PUBLIC, copilot_app;
GRANT SELECT, INSERT ON audit_logs TO copilot_app;

-- Enable AND Force RLS on every tenant-scoped table
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_chunks FORCE ROW LEVEL SECURITY;

ALTER TABLE chat_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_sessions FORCE ROW LEVEL SECURITY;

ALTER TABLE chat_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_messages FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

ALTER TABLE eval_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE eval_runs FORCE ROW LEVEL SECURITY;

-- Drop old policies for idempotent re-runs
DROP POLICY IF EXISTS tenants_isolation_select ON tenants;
DROP POLICY IF EXISTS users_isolation_all ON users;
DROP POLICY IF EXISTS users_isolation_select ON users;
DROP POLICY IF EXISTS users_isolation_admin_write ON users;
DROP POLICY IF EXISTS documents_isolation_select ON documents;
DROP POLICY IF EXISTS documents_isolation_insert ON documents;
DROP POLICY IF EXISTS documents_isolation_update ON documents;
DROP POLICY IF EXISTS documents_isolation_delete ON documents;
DROP POLICY IF EXISTS chunks_isolation_select ON document_chunks;
DROP POLICY IF EXISTS chunks_isolation_insert ON document_chunks;
DROP POLICY IF EXISTS chunks_isolation_update ON document_chunks;
DROP POLICY IF EXISTS chunks_isolation_delete ON document_chunks;
DROP POLICY IF EXISTS chat_sessions_isolation_all ON chat_sessions;
DROP POLICY IF EXISTS chat_messages_isolation_all ON chat_messages;
DROP POLICY IF EXISTS audit_logs_isolation_all ON audit_logs;
DROP POLICY IF EXISTS audit_logs_isolation_select ON audit_logs;
DROP POLICY IF EXISTS audit_logs_isolation_insert ON audit_logs;
DROP POLICY IF EXISTS eval_runs_isolation_all ON eval_runs;

-- Tenants: tenant can only inspect its own tenant record
CREATE POLICY tenants_isolation_select ON tenants
    FOR SELECT
    USING (id = app_current_tenant_id());

-- Users: self-read or tenant-admin read/write only
CREATE POLICY users_isolation_select ON users
    FOR SELECT
    USING (
        tenant_id = app_current_tenant_id()
        AND (id = app_current_user_id() OR app_current_user_role() = 'admin')
    );

CREATE POLICY users_isolation_admin_write ON users
    FOR ALL
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() = 'admin'
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() = 'admin'
    );

-- Documents: tenant isolation + RBAC visibility tier enforcement
CREATE POLICY documents_isolation_select ON documents
    FOR SELECT
    USING (
        tenant_id = app_current_tenant_id()
        AND app_can_read_tier(visibility_tier)
    );

CREATE POLICY documents_isolation_insert ON documents
    FOR INSERT
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() IN ('admin', 'engineer')
        AND app_can_read_tier(visibility_tier)
    );

CREATE POLICY documents_isolation_update ON documents
    FOR UPDATE
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() IN ('admin', 'engineer')
        AND app_can_read_tier(visibility_tier)
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_can_read_tier(visibility_tier)
    );

CREATE POLICY documents_isolation_delete ON documents
    FOR DELETE
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() = 'admin'
    );

-- Document Chunks: tenant isolation + RBAC visibility tier enforcement
CREATE POLICY chunks_isolation_select ON document_chunks
    FOR SELECT
    USING (
        tenant_id = app_current_tenant_id()
        AND app_can_read_tier(visibility_tier)
    );

CREATE POLICY chunks_isolation_insert ON document_chunks
    FOR INSERT
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() IN ('admin', 'engineer')
        AND app_can_read_tier(visibility_tier)
    );

CREATE POLICY chunks_isolation_update ON document_chunks
    FOR UPDATE
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() IN ('admin', 'engineer')
        AND app_can_read_tier(visibility_tier)
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND app_can_read_tier(visibility_tier)
    );

CREATE POLICY chunks_isolation_delete ON document_chunks
    FOR DELETE
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() IN ('admin', 'engineer')
        AND app_can_read_tier(visibility_tier)
    );

-- Chat Sessions & Messages: strictly isolated per tenant, per user, AND per visibility tier
CREATE POLICY chat_sessions_isolation_all ON chat_sessions
    FOR ALL
    USING (
        tenant_id = app_current_tenant_id()
        AND user_id = app_current_user_id()
        AND app_can_read_tier(max_visibility_tier)
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND user_id = app_current_user_id()
        AND app_can_read_tier(max_visibility_tier)
    );

CREATE POLICY chat_messages_isolation_all ON chat_messages
    FOR ALL
    USING (
        tenant_id = app_current_tenant_id()
        AND user_id = app_current_user_id()
        AND app_can_read_tier(max_visibility_tier)
    )
    WITH CHECK (
        tenant_id = app_current_tenant_id()
        AND user_id = app_current_user_id()
        AND app_can_read_tier(max_visibility_tier)
    );

-- Audit Logs: strictly append-only (SELECT for admins, INSERT for tenant, NO UPDATE/DELETE)
CREATE POLICY audit_logs_isolation_select ON audit_logs
    FOR SELECT
    USING (
        tenant_id = app_current_tenant_id()
        AND app_current_user_role() = 'admin'
    );

CREATE POLICY audit_logs_isolation_insert ON audit_logs
    FOR INSERT
    WITH CHECK (
        tenant_id = app_current_tenant_id()
    );

-- Trigger enforcing append-only immutability on audit_logs even against privileged mutations
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is immutable and append-only: % is forbidden', TG_OP
        USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

-- Eval Runs: strictly isolated per tenant
CREATE POLICY eval_runs_isolation_all ON eval_runs
    FOR ALL
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());
