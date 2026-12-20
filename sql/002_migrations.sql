-- 002_migrations.sql: Idempotent forward schema upgrades from v1/v2 to v3.
-- Ensures existing v1 databases gain missing columns, backfills, auth tables, and indexes.

ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE documents ADD COLUMN IF NOT EXISTS service TEXT NOT NULL DEFAULT 'platform';
ALTER TABLE documents ADD COLUMN IF NOT EXISTS doc_type TEXT NOT NULL DEFAULT 'runbook';
ALTER TABLE documents ADD COLUMN IF NOT EXISTS visibility_tier TEXT NOT NULL DEFAULT 'internal';
ALTER TABLE documents ADD COLUMN IF NOT EXISTS chunk_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE documents ADD COLUMN IF NOT EXISTS embedding_model TEXT NOT NULL DEFAULT 'local:technical-v1:384';

ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT '';
ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS service TEXT NOT NULL DEFAULT 'platform';
ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS doc_type TEXT NOT NULL DEFAULT 'runbook';
ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS visibility_tier TEXT NOT NULL DEFAULT 'internal';
ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS token_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS embedding_model TEXT NOT NULL DEFAULT 'local:technical-v1:384';
ALTER TABLE document_chunks ADD COLUMN IF NOT EXISTS embedding_dim INTEGER NOT NULL DEFAULT 384;

-- Ensure generated FTS column exists even on minimal v1 schemas
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'document_chunks' AND column_name = 'fts'
    ) THEN
        ALTER TABLE document_chunks
            ADD COLUMN fts tsvector GENERATED ALWAYS AS (
                setweight(to_tsvector('english', coalesce(title, '')), 'A') ||
                setweight(to_tsvector('english', coalesce(section_path, '')), 'A') ||
                setweight(to_tsvector('english', coalesce(service, '') || ' ' || coalesce(doc_type, '')), 'B') ||
                setweight(to_tsvector('english', coalesce(content, '')), 'C')
            ) STORED;
    END IF;
END $$;

ALTER TABLE chat_sessions ADD COLUMN IF NOT EXISTS max_visibility_tier TEXT NOT NULL DEFAULT 'public';
ALTER TABLE chat_sessions ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chat_sessions_max_visibility_tier_check'
    ) THEN
        ALTER TABLE chat_sessions
            ADD CONSTRAINT chat_sessions_max_visibility_tier_check
            CHECK (max_visibility_tier IN ('public', 'internal', 'restricted'));
    END IF;
END $$;

ALTER TABLE chat_messages ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE chat_messages ADD COLUMN IF NOT EXISTS retrieval_debug JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE chat_messages ADD COLUMN IF NOT EXISTS max_visibility_tier TEXT NOT NULL DEFAULT 'public';

ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS user_role TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS meta JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Eliminate cross-tier external_id existence oracle by scoping uniqueness by visibility_tier
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'documents_tenant_id_external_id_key'
    ) THEN
        ALTER TABLE documents DROP CONSTRAINT documents_tenant_id_external_id_key;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'documents_tenant_tier_external_id_key'
    ) THEN
        ALTER TABLE documents
            ADD CONSTRAINT documents_tenant_tier_external_id_key
            UNIQUE (tenant_id, visibility_tier, external_id);
    END IF;
END $$;

-- Backfill chunk metadata & chat_messages.user_id on legacy v1 databases
UPDATE document_chunks dc
SET title = CASE WHEN dc.title = '' THEN d.title ELSE dc.title END,
    service = d.service,
    doc_type = d.doc_type,
    visibility_tier = d.visibility_tier
FROM documents d
WHERE dc.document_id = d.id
  AND dc.title = '';

UPDATE chat_messages cm
SET user_id = cs.user_id
FROM chat_sessions cs
WHERE cm.session_id = cs.id
  AND cm.user_id IS NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM chat_messages WHERE user_id IS NULL) THEN
        ALTER TABLE chat_messages ALTER COLUMN user_id SET NOT NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chat_messages_max_visibility_tier_check'
    ) THEN
        ALTER TABLE chat_messages
            ADD CONSTRAINT chat_messages_max_visibility_tier_check
            CHECK (max_visibility_tier IN ('public', 'internal', 'restricted'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_users_tenant ON users (tenant_id);
CREATE INDEX IF NOT EXISTS idx_documents_tenant_filters ON documents (tenant_id, service, doc_type, visibility_tier);
CREATE INDEX IF NOT EXISTS idx_chunks_tenant_doc ON document_chunks (tenant_id, document_id);
CREATE INDEX IF NOT EXISTS idx_chunks_tenant_filters ON document_chunks (tenant_id, visibility_tier, service, doc_type);
CREATE INDEX IF NOT EXISTS idx_chunks_fts ON document_chunks USING GIN (fts);
CREATE INDEX IF NOT EXISTS idx_chunks_embedding_hnsw ON document_chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS idx_chunks_content_trgm ON document_chunks USING GIN (content gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_chat_sessions_tenant_user ON chat_sessions (tenant_id, user_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_chat_messages_session ON chat_messages (tenant_id, user_id, session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_time ON audit_logs (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_eval_runs_tenant_time ON eval_runs (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_updated ON login_attempts (updated_at);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_exp ON revoked_tokens (expires_at);
