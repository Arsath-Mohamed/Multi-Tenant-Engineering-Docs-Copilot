-- 003_rls.sql: Least-privilege roles, SECURITY DEFINER auth helpers, forced RLS, and immutable audit logs.
-- Assumes non-superuser roles `copilot_app` and `copilot_auth` exist.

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

-- Narrow SECURITY DEFINER functions for copilot_auth so runtime auth/provisioning never uses superuser
CREATE OR REPLACE FUNCTION auth_lookup_login(p_tenant_slug TEXT, p_email TEXT)
RETURNS TABLE (
    user_id UUID,
    email TEXT,
    display_name TEXT,
    role TEXT,
    password_hash TEXT,
    is_active BOOLEAN,
    token_version INTEGER,
    tenant_id UUID,
    tenant_slug TEXT,
    tenant_name TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT u.id, u.email, u.display_name, u.role, u.password_hash,
           u.is_active, u.token_version, t.id, t.slug, t.name
    FROM users u
    JOIN tenants t ON t.id = u.tenant_id
    WHERE t.slug = p_tenant_slug AND lower(u.email) = lower(p_email)
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION auth_verify_session_user(
    p_tenant_id UUID,
    p_user_id UUID,
    p_jti UUID
)
RETURNS TABLE (
    role TEXT,
    is_active BOOLEAN,
    token_version INTEGER,
    is_revoked BOOLEAN,
    email TEXT,
    display_name TEXT,
    tenant_slug TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT u.role,
           u.is_active,
           u.token_version,
           EXISTS(SELECT 1 FROM revoked_tokens rt WHERE rt.jti = p_jti) AS is_revoked,
           u.email,
           u.display_name,
           t.slug
    FROM users u
    JOIN tenants t ON t.id = u.tenant_id
    WHERE u.id = p_user_id AND u.tenant_id = p_tenant_id
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION auth_change_password(
    p_tenant_id UUID,
    p_user_id UUID,
    p_new_hash TEXT
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_new_ver INTEGER;
BEGIN
    UPDATE users
    SET password_hash = p_new_hash,
        token_version = token_version + 1
    WHERE id = p_user_id
      AND tenant_id = p_tenant_id
      AND is_active = true
    RETURNING token_version INTO v_new_ver;
    RETURN v_new_ver;
END;
$$;

CREATE OR REPLACE FUNCTION auth_revoke_token(p_jti UUID, p_expires_at TIMESTAMPTZ)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    INSERT INTO revoked_tokens (jti, expires_at)
    VALUES (p_jti, p_expires_at)
    ON CONFLICT (jti) DO NOTHING;

    DELETE FROM revoked_tokens WHERE expires_at < now();
END;
$$;

CREATE OR REPLACE FUNCTION provision_tenant_with_admin(
    p_tenant_id UUID,
    p_slug TEXT,
    p_name TEXT,
    p_plan TEXT,
    p_user_id UUID,
    p_email TEXT,
    p_display_name TEXT,
    p_password_hash TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    INSERT INTO tenants (id, slug, name, plan)
    VALUES (p_tenant_id, p_slug, p_name, p_plan);

    INSERT INTO users (id, tenant_id, email, display_name, role, password_hash, is_active, token_version)
    VALUES (p_user_id, p_tenant_id, p_email, p_display_name, 'admin', p_password_hash, true, 1);
END;
$$;

-- Least-privilege DML grants for copilot_app (tenant-scoped RLS data role)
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
REVOKE ALL ON audit_logs FROM PUBLIC, copilot_app, copilot_auth;
GRANT SELECT, INSERT ON audit_logs TO copilot_app;

-- Strictly isolated privileges for copilot_auth (no direct access to tenant documents/chat/audit tables)
REVOKE ALL ON
    tenants,
    users,
    documents,
    document_chunks,
    chat_sessions,
    chat_messages,
    audit_logs,
    eval_runs,
    schema_migrations
FROM PUBLIC, copilot_auth;

GRANT USAGE ON SCHEMA public TO copilot_auth;
GRANT SELECT, INSERT, UPDATE, DELETE ON login_attempts, revoked_tokens TO copilot_auth;

REVOKE ALL ON FUNCTION
    auth_lookup_login(TEXT, TEXT),
    auth_verify_session_user(UUID, UUID, UUID),
    auth_change_password(UUID, UUID, TEXT),
    auth_revoke_token(UUID, TIMESTAMPTZ),
    provision_tenant_with_admin(UUID, TEXT, TEXT, TEXT, UUID, TEXT, TEXT, TEXT)
FROM PUBLIC, copilot_app;

GRANT EXECUTE ON FUNCTION
    auth_lookup_login(TEXT, TEXT),
    auth_verify_session_user(UUID, UUID, UUID),
    auth_change_password(UUID, UUID, TEXT),
    auth_revoke_token(UUID, TIMESTAMPTZ),
    provision_tenant_with_admin(UUID, TEXT, TEXT, TEXT, UUID, TEXT, TEXT, TEXT)
TO copilot_auth;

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

CREATE POLICY tenants_isolation_select ON tenants
    FOR SELECT
    USING (id = app_current_tenant_id());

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

CREATE POLICY eval_runs_isolation_all ON eval_runs
    FOR ALL
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());
