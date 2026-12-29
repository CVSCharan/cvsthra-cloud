BEGIN;

-- Phase 1B.3 (Sprint S2): Cloud Sync Envelopes & Durable Idempotency
-- Enforces FORCE ROW LEVEL SECURITY scoped to app.current_user_id.

-- 1. Preflight: runtime role orp_app must exist and must not bypass RLS.
DO $$
DECLARE
  v_rolsuper BOOLEAN;
  v_rolbypassrls BOOLEAN;
BEGIN
  SELECT rolsuper, rolbypassrls INTO v_rolsuper, v_rolbypassrls
  FROM pg_roles WHERE rolname = 'orp_app';

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration 0008 preflight failed: role orp_app does not exist';
  END IF;
  IF v_rolsuper THEN
    RAISE EXCEPTION 'Migration 0008 preflight failed: role orp_app must be NOSUPERUSER';
  END IF;
  IF v_rolbypassrls THEN
    RAISE EXCEPTION 'Migration 0008 preflight failed: role orp_app must be NOBYPASSRLS';
  END IF;
END $$;

-- 2. Sync envelopes table (strictly allowlisted domain payloads).
CREATE TABLE IF NOT EXISTS public.sync_envelopes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('routing_profile', 'project', 'usage_snapshot')),
    resource_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    origin TEXT NOT NULL CHECK (origin IN ('gateway', 'cloud', 'desktop')),
    idempotency_key TEXT NOT NULL,
    payload JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ,
    UNIQUE (user_id, resource_type, resource_id)
);

CREATE INDEX IF NOT EXISTS idx_sync_envelopes_user_updated
    ON public.sync_envelopes (user_id, updated_at DESC);

-- 3. Durable idempotency ledger scoped by (user_id, idempotency_key).
CREATE TABLE IF NOT EXISTS public.sync_idempotency (
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('PUT', 'DELETE')),
    resource_type TEXT NOT NULL CHECK (resource_type IN ('routing_profile', 'project', 'usage_snapshot')),
    resource_id TEXT NOT NULL,
    request_hash BYTEA NOT NULL,
    status_code INTEGER NOT NULL,
    response_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '24 hours'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_sync_idempotency_expires_at
    ON public.sync_idempotency (expires_at);

-- 4. Enable and FORCE Row Level Security.
ALTER TABLE public.sync_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sync_envelopes FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS sync_envelopes_tenant_isolation ON public.sync_envelopes;
CREATE POLICY sync_envelopes_tenant_isolation ON public.sync_envelopes
    FOR ALL
    USING (
        user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
        OR current_setting('app.bypass_rls', true) = 'on'
    )
    WITH CHECK (
        user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
        OR current_setting('app.bypass_rls', true) = 'on'
    );

ALTER TABLE public.sync_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sync_idempotency FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS sync_idempotency_tenant_isolation ON public.sync_idempotency;
CREATE POLICY sync_idempotency_tenant_isolation ON public.sync_idempotency
    FOR ALL
    USING (
        user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
        OR current_setting('app.bypass_rls', true) = 'on'
    )
    WITH CHECK (
        user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
        OR current_setting('app.bypass_rls', true) = 'on'
    );

-- 5. Least-privilege grants to runtime role orp_app.
GRANT SELECT, INSERT, UPDATE, DELETE ON public.sync_envelopes, public.sync_idempotency TO orp_app;

COMMIT;
