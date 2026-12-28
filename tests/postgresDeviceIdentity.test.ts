import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Pool } from "pg";

function findBin(name: string): string | null {
  const candidates = [`/opt/homebrew/bin/${name}`, `/usr/local/bin/${name}`, `/usr/bin/${name}`];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return null;
}

async function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate free port")));
        return;
      }
      const { port } = addr;
      srv.close(() => resolvePort(port));
    });
  });
}

const initdbBin = findBin("initdb");
const pgCtlBin = findBin("pg_ctl");
const psqlBin = findBin("psql");
const testPostgresUrl = process.env.TEST_POSTGRES_URL?.trim() || "";
const hasLocalPg = Boolean(initdbBin && pgCtlBin && psqlBin);
const canRunPg = Boolean(testPostgresUrl || hasLocalPg);
const requirePgTests = process.env.REQUIRE_PG_TESTS === "1";

if (requirePgTests && !canRunPg) {
  throw new Error(
    "PostgreSQL integration tests are required (REQUIRE_PG_TESTS=1) but neither TEST_POSTGRES_URL nor local Postgres binaries were found.",
  );
}

const USER_A = "10000000-0000-4000-8000-00000000000a";
const USER_B = "20000000-0000-4000-8000-00000000000b";
const INSTALL_A = "30000000-0000-4000-8000-00000000000a";
const DEVICE_A = "40000000-0000-4000-8000-00000000000a";

function sha256Buf(raw: string): Buffer {
  return createHash("sha256").update(raw, "utf8").digest();
}

describe.skipIf(!canRunPg)("PostgreSQL 0007 device identity, bootstrap, and FORCE RLS", () => {
  let pgDir = "";
  let adminPool: Pool;
  let appPool: Pool;

  beforeAll(async () => {
    let adminUrl = testPostgresUrl;
    let appUrl = "";

    if (!adminUrl) {
      pgDir = mkdtempSync(join(tmpdir(), "orp-pg-0007-"));
      const port = await getFreePort();
      execFileSync(
        initdbBin!,
        ["-D", pgDir, "-A", "trust", "-U", "postgres", "--encoding=UTF8", "--locale=C"],
        { stdio: "ignore" },
      );
      execFileSync(
        pgCtlBin!,
        ["-D", pgDir, "-l", join(pgDir, "pg.log"), "-o", `-k ${pgDir} -p ${port}`, "start"],
        { stdio: "ignore" },
      );
      adminUrl = `postgres://postgres@127.0.0.1:${port}/postgres`;
      appUrl = `postgres://orp_app:orp_app_test_pw@127.0.0.1:${port}/postgres`;
    } else {
      const parsed = new URL(adminUrl);
      parsed.username = "orp_app";
      parsed.password = "orp_app_test_pw";
      appUrl = parsed.toString();
    }

    adminPool = new Pool({ connectionString: adminUrl });
    await adminPool.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'orp_app') THEN
          CREATE ROLE orp_app LOGIN PASSWORD 'orp_app_test_pw' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
        ELSE
          ALTER ROLE orp_app WITH LOGIN PASSWORD 'orp_app_test_pw' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
        END IF;
      END $$;
    `);

    const drizzleDir = resolve(import.meta.dir, "../drizzle");
    for (const file of [
      "0000_initial.sql",
      "0001_revoked_tokens.sql",
      "0002_force_rls.sql",
      "0003_budget_reservations.sql",
      "0004_demo_daily_pool.sql",
      "0005_conversational_workspace.sql",
      "0006_identity_and_collaboration.sql",
      "0007_device_identity.sql",
    ]) {
      await adminPool.query(readFileSync(join(drizzleDir, file), "utf-8"));
    }

    // Verify idempotent re-execution of 0007
    await adminPool.query(readFileSync(join(drizzleDir, "0007_device_identity.sql"), "utf-8"));

    await adminPool.query(
      `INSERT INTO users (id, email, role) VALUES ($1, 'a@example.com', 'member'), ($2, 'b@example.com', 'member') ON CONFLICT (id) DO NOTHING`,
      [USER_A, USER_B],
    );

    appPool = new Pool({ connectionString: appUrl });
  });

  afterAll(async () => {
    await appPool?.end();
    await adminPool?.end();
    if (pgDir && pgCtlBin) {
      try {
        execFileSync(pgCtlBin, ["-D", pgDir, "stop", "-m", "immediate"], { stdio: "ignore" });
      } catch {
        // ignore
      }
      rmSync(pgDir, { recursive: true, force: true });
    }
  });

  it("verifies orp_app and orp_auth_lookup are NOSUPERUSER and NOBYPASSRLS", async () => {
    const res = await adminPool.query(
      `SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname IN ('orp_app', 'orp_auth_lookup') ORDER BY rolname`,
    );
    expect(res.rows).toEqual([
      { rolname: "orp_app", rolsuper: false, rolbypassrls: false },
      { rolname: "orp_auth_lookup", rolsuper: false, rolbypassrls: false },
    ]);
  });

  it("resolves active device via SECURITY DEFINER bootstrap without GUC, and fails closed on expired/revoked", async () => {
    await adminPool.query(
      `INSERT INTO public.devices (id, user_id, installation_id, device_name, platform, status)
       VALUES ($1, $2, $3, 'MacBook Pro', 'darwin', 'active')`,
      [DEVICE_A, USER_A, INSTALL_A],
    );

    const activeToken = "cvsthra_dev_active_secret_123";
    const expiredToken = "cvsthra_dev_expired_secret_123";
    const revokedToken = "cvsthra_dev_revoked_secret_123";

    await adminPool.query(
      `INSERT INTO cvsthra_auth.device_credentials (device_id, user_id, token_prefix, token_hash, status, expires_at, revoked_at)
       VALUES
         ($1, $2, 'cvsthra_dev_', $3, 'active', NOW() + INTERVAL '90 days', NULL),
         ($1, $2, 'cvsthra_dev_', $4, 'active', NOW() - INTERVAL '1 minute', NULL),
         ($1, $2, 'cvsthra_dev_', $5, 'revoked', NOW() + INTERVAL '90 days', NOW())`,
      [DEVICE_A, USER_A, sha256Buf(activeToken), sha256Buf(expiredToken), sha256Buf(revokedToken)],
    );

    // Without tenant GUC, direct SELECT by orp_app returns 0 rows under FORCE RLS
    const directRes = await appPool.query(`SELECT id FROM cvsthra_auth.device_credentials`);
    expect(directRes.rows).toEqual([]);

    // Bootstrap function resolves ONLY the active, unexpired, unrevoked credential
    const activeRes = await appPool.query(
      `SELECT device_id, user_id, scopes, status FROM cvsthra_auth.lookup_device_by_token_hash($1)`,
      [sha256Buf(activeToken)],
    );
    expect(activeRes.rows).toHaveLength(1);
    expect(activeRes.rows[0].device_id).toBe(DEVICE_A);
    expect(activeRes.rows[0].user_id).toBe(USER_A);

    const expiredRes = await appPool.query(
      `SELECT device_id FROM cvsthra_auth.lookup_device_by_token_hash($1)`,
      [sha256Buf(expiredToken)],
    );
    expect(expiredRes.rows).toEqual([]);

    const revokedRes = await appPool.query(
      `SELECT device_id FROM cvsthra_auth.lookup_device_by_token_hash($1)`,
      [sha256Buf(revokedToken)],
    );
    expect(revokedRes.rows).toEqual([]);
  });

  it("enforces cross-tenant FORCE RLS, WITH CHECK, and transaction-local GUC cleanup", async () => {
    const client = await appPool.connect();
    try {
      await client.query("BEGIN");
      await client.query(`SELECT set_config('app.current_user_id', $1, true)`, [USER_B]);

      // User B sees 0 of User A's devices
      const seen = await client.query(`SELECT id FROM public.devices`);
      expect(seen.rows).toEqual([]);

      // User B cannot forge User A's user_id via WITH CHECK
      await expect(
        client.query(
          `INSERT INTO public.devices (user_id, installation_id, device_name, platform)
           VALUES ($1, gen_random_uuid(), 'Forged', 'linux')`,
          [USER_A],
        ),
      ).rejects.toThrow(/row-level security policy/i);

      await client.query("ROLLBACK");

      // After ROLLBACK, pooled connection has cleared app.current_user_id
      const gucAfter = await client.query(
        `SELECT current_setting('app.current_user_id', true) AS val`,
      );
      expect(gucAfter.rows[0].val).toBe("");
    } finally {
      client.release();
    }
  });

  it("enforces least-privilege role boundaries, revoked-device fail-closed, audit isolation, and search_path safety", async () => {
    // 1. orp_app cannot assume orp_auth_lookup, and orp_auth_lookup has zero privileges on unrelated tenant tables
    const privs = await adminPool.query(`
      SELECT
        pg_has_role('orp_app', 'orp_auth_lookup', 'MEMBER') AS app_is_lookup_member,
        has_table_privilege('orp_auth_lookup', 'public.projects', 'SELECT') AS lookup_can_read_projects,
        has_table_privilege('orp_auth_lookup', 'public.user_keys', 'SELECT') AS lookup_can_read_keys,
        has_schema_privilege('orp_auth_lookup', 'cvsthra_auth', 'CREATE') AS lookup_can_create_in_auth,
        has_schema_privilege('orp_app', 'cvsthra_auth', 'CREATE') AS app_can_create_in_auth
    `);
    expect(privs.rows[0]).toEqual({
      app_is_lookup_member: false,
      lookup_can_read_projects: false,
      lookup_can_read_keys: false,
      lookup_can_create_in_auth: false,
      app_can_create_in_auth: false,
    });

    // 2. Direct SELECT on public.devices and public.device_audit_events without GUC returns 0 rows
    expect((await appPool.query(`SELECT id FROM public.devices`)).rows).toEqual([]);
    expect((await appPool.query(`SELECT id FROM public.device_audit_events`)).rows).toEqual([]);

    // 3. Audit event cross-tenant isolation
    await adminPool.query(
      `INSERT INTO public.device_audit_events (device_id, user_id, event_type, ip_hash)
       VALUES ($1, $2, 'paired', 'iphash_a')`,
      [DEVICE_A, USER_A],
    );
    const client = await appPool.connect();
    try {
      await client.query("BEGIN");
      await client.query(`SELECT set_config('app.current_user_id', $1, true)`, [USER_B]);
      expect((await client.query(`SELECT id FROM public.device_audit_events`)).rows).toEqual([]);
      await expect(
        client.query(
          `INSERT INTO public.device_audit_events (device_id, user_id, event_type) VALUES ($1, $2, 'paired')`,
          [DEVICE_A, USER_A],
        ),
      ).rejects.toThrow(/row-level security policy/i);
      await client.query("ROLLBACK");
    } finally {
      client.release();
    }

    // 4. pg_temp shadowing cannot hijack cvsthra_auth.lookup_device_by_token_hash
    const shadowClient = await appPool.connect();
    try {
      await shadowClient.query("BEGIN");
      await shadowClient.query(`SET LOCAL search_path = pg_temp, public`);
      await shadowClient.query(
        `CREATE TEMP TABLE device_credentials (device_id UUID, user_id UUID, token_hash BYTEA, scopes TEXT[], status TEXT, expires_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ)`,
      );
      const res = await shadowClient.query(
        `SELECT device_id FROM cvsthra_auth.lookup_device_by_token_hash($1)`,
        [sha256Buf("cvsthra_dev_active_secret_123")],
      );
      expect(res.rows).toHaveLength(1);
      expect(res.rows[0].device_id).toBe(DEVICE_A);
      await shadowClient.query("ROLLBACK");
    } finally {
      shadowClient.release();
    }

    // 5. Revoking the device fails closed even when the credential row itself is still 'active'
    await adminPool.query(
      `UPDATE public.devices SET status = 'revoked', revoked_at = NOW() WHERE id = $1`,
      [DEVICE_A],
    );
    const revokedDeviceLookup = await appPool.query(
      `SELECT device_id FROM cvsthra_auth.lookup_device_by_token_hash($1)`,
      [sha256Buf("cvsthra_dev_active_secret_123")],
    );
    expect(revokedDeviceLookup.rows).toEqual([]);
  });
});
