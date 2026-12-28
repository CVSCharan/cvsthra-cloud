BEGIN;

-- Phase 1B.2 (Sprint S2): Device Identity, Scoped Opaque Credentials,
-- Pairing Codes, Audit Events, and Narrowly Scoped SECURITY DEFINER Lookup.

-- 1. Preflight: runtime role orp_app must exist and must not bypass RLS.
DO $$
DECLARE
  v_rolsuper BOOLEAN;
  v_rolbypassrls BOOLEAN;
BEGIN
  SELECT rolsuper, rolbypassrls INTO v_rolsuper, v_rolbypassrls
  FROM pg_roles WHERE rolname = 'orp_app';

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration 0007 preflight failed: role orp_app does not exist';
  END IF;
  IF v_rolsuper THEN
    RAISE EXCEPTION 'Migration 0007 preflight failed: role orp_app must be NOSUPERUSER';
  END IF;
  IF v_rolbypassrls THEN
    RAISE EXCEPTION 'Migration 0007 preflight failed: role orp_app must be NOBYPASSRLS';
  END IF;
END $$;

-- 2. Dedicated non-superuser lookup role & restricted auth schema.
-- Note for managed PostgreSQL (e.g., Neon): if the migration role lacks CREATEROLE,
-- pre-provision `orp_auth_lookup` (NOLOGIN NOSUPERUSER NOBYPASSRLS) alongside `orp_app`.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'orp_auth_lookup') THEN
    CREATE ROLE orp_auth_lookup NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS cvsthra_auth;
REVOKE ALL ON SCHEMA cvsthra_auth FROM PUBLIC, orp_app, orp_auth_lookup;
GRANT USAGE ON SCHEMA cvsthra_auth TO orp_app, orp_auth_lookup;
GRANT USAGE ON SCHEMA public TO orp_app, orp_auth_lookup;

-- 3. Tenant-owned device & pairing tables.
CREATE TABLE IF NOT EXISTS public.devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    installation_id UUID NOT NULL,
    device_name TEXT NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('darwin', 'linux', 'win32', 'unknown')),
    auth_method TEXT NOT NULL DEFAULT 'opaque_token' CHECK (auth_method IN ('opaque_token', 'ed25519_pop')),
    public_key TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    last_seen_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, installation_id)
);

CREATE INDEX IF NOT EXISTS idx_devices_user_status ON public.devices (user_id, status);

CREATE TABLE IF NOT EXISTS cvsthra_auth.device_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id UUID NOT NULL REFERENCES public.devices(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    token_prefix TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL DEFAULT ARRAY['device:sync:read', 'device:sync:write', 'device:usage:report']::TEXT[],
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_device_credentials_device_status
    ON cvsthra_auth.device_credentials (device_id, status);
CREATE INDEX IF NOT EXISTS idx_device_credentials_expires_at
    ON cvsthra_auth.device_credentials (expires_at);

CREATE TABLE IF NOT EXISTS public.device_link_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL UNIQUE,
    code_challenge TEXT NOT NULL,
    installation_id UUID NOT NULL,
    scopes TEXT[] NOT NULL DEFAULT ARRAY['device:sync:read', 'device:sync:write', 'device:usage:report']::TEXT[],
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_device_link_codes_expires_at
    ON public.device_link_codes (expires_at);

CREATE TABLE IF NOT EXISTS public.device_audit_events (
    id BIGSERIAL PRIMARY KEY,
    device_id UUID REFERENCES public.devices(id) ON DELETE SET NULL,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (
        event_type IN ('paired', 'token_issued', 'token_rotated', 'revoked', 'unlinked', 'auth_rejected')
    ),
    ip_hash TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_device_audit_events_user_created
    ON public.device_audit_events (user_id, created_at DESC);

-- 4. FORCE RLS on all device tables.
ALTER TABLE public.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.devices FORCE ROW LEVEL SECURITY;
ALTER TABLE cvsthra_auth.device_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE cvsthra_auth.device_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE public.device_link_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.device_link_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE public.device_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.device_audit_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS devices_tenant_isolation ON public.devices;
CREATE POLICY devices_tenant_isolation ON public.devices
    FOR ALL TO orp_app
    USING (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    )
    WITH CHECK (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    );

DROP POLICY IF EXISTS device_credentials_tenant_isolation ON cvsthra_auth.device_credentials;
CREATE POLICY device_credentials_tenant_isolation ON cvsthra_auth.device_credentials
    FOR ALL TO orp_app
    USING (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    )
    WITH CHECK (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    );

DROP POLICY IF EXISTS device_link_codes_tenant_isolation ON public.device_link_codes;
CREATE POLICY device_link_codes_tenant_isolation ON public.device_link_codes
    FOR ALL TO orp_app
    USING (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    )
    WITH CHECK (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    );

DROP POLICY IF EXISTS device_audit_events_tenant_isolation ON public.device_audit_events;
CREATE POLICY device_audit_events_tenant_isolation ON public.device_audit_events
    FOR ALL TO orp_app
    USING (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    )
    WITH CHECK (
        current_setting('app.bypass_rls', true) = 'on'
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::UUID
    );

-- 5. Least-privilege pre-auth lookup grants & policies for orp_auth_lookup ONLY.
REVOKE ALL ON public.devices FROM PUBLIC, orp_auth_lookup;
REVOKE ALL ON cvsthra_auth.device_credentials FROM PUBLIC, orp_auth_lookup;
REVOKE ALL ON public.device_link_codes FROM PUBLIC, orp_auth_lookup;
REVOKE ALL ON public.device_audit_events FROM PUBLIC, orp_auth_lookup;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.devices TO orp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON cvsthra_auth.device_credentials TO orp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.device_link_codes TO orp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.device_audit_events TO orp_app;
GRANT USAGE, SELECT ON SEQUENCE public.device_audit_events_id_seq TO orp_app;

GRANT SELECT (id, user_id, status, revoked_at) ON public.devices TO orp_auth_lookup;
GRANT SELECT (device_id, user_id, token_hash, scopes, status, expires_at, revoked_at)
    ON cvsthra_auth.device_credentials TO orp_auth_lookup;

DROP POLICY IF EXISTS devices_auth_lookup_select ON public.devices;
CREATE POLICY devices_auth_lookup_select ON public.devices
    FOR SELECT TO orp_auth_lookup
    USING (true);

DROP POLICY IF EXISTS device_credentials_auth_lookup_select ON cvsthra_auth.device_credentials;
CREATE POLICY device_credentials_auth_lookup_select ON cvsthra_auth.device_credentials
    FOR SELECT TO orp_auth_lookup
    USING (true);

-- 6. Narrowly scoped SECURITY DEFINER lookup function owned by orp_auth_lookup.
CREATE OR REPLACE FUNCTION cvsthra_auth.lookup_device_by_token_hash(p_token_hash BYTEA)
RETURNS TABLE (
    device_id UUID,
    user_id UUID,
    scopes TEXT[],
    status TEXT,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, cvsthra_auth
AS $$
    SELECT
        dc.device_id,
        dc.user_id,
        dc.scopes,
        dc.status,
        dc.expires_at,
        dc.revoked_at
    FROM cvsthra_auth.device_credentials AS dc
    INNER JOIN public.devices AS d
        ON d.id = dc.device_id
       AND d.user_id = dc.user_id
    WHERE dc.token_hash = p_token_hash
      AND dc.status = 'active'
      AND dc.revoked_at IS NULL
      AND dc.expires_at > NOW()
      AND d.status = 'active'
      AND d.revoked_at IS NULL
    LIMIT 1;
$$;

ALTER FUNCTION cvsthra_auth.lookup_device_by_token_hash(BYTEA) OWNER TO orp_auth_lookup;
REVOKE ALL ON FUNCTION cvsthra_auth.lookup_device_by_token_hash(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cvsthra_auth.lookup_device_by_token_hash(BYTEA) TO orp_app;

COMMIT;
