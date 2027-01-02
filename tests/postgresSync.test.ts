import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Pool } from "pg";
import { PostgresSyncStore, SyncError } from "../src/db/syncStore";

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

const USER_A = "10000000-0000-4000-8000-0000000000aa";
const USER_B = "20000000-0000-4000-8000-0000000000bb";

describe.skipIf(!canRunPg)("PostgreSQL Phase 1B.3 S2 PostgresSyncStore RLS, If-Match & Idempotency", () => {
  let pgDir = "";
  let adminPool: Pool;
  let appPool: Pool;
  let store: PostgresSyncStore;

  beforeAll(async () => {
    let adminUrl = testPostgresUrl;
    let appUrl = "";

    if (!adminUrl) {
      pgDir = mkdtempSync(join(tmpdir(), "orp-pg-sync-"));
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
      "0008_sync_envelopes.sql",
    ]) {
      await adminPool.query(readFileSync(join(drizzleDir, file), "utf-8"));
    }

    await adminPool.query(
      `INSERT INTO users (id, email, role)
       VALUES ($1, 'sync-a@example.com', 'member'), ($2, 'sync-b@example.com', 'member')
       ON CONFLICT (id) DO NOTHING`,
      [USER_A, USER_B],
    );

    appPool = new Pool({ connectionString: appUrl });
    store = new PostgresSyncStore(appPool);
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

  it("enforces FORCE RLS, cross-tenant isolation, atomic If-Match, concurrent races, and durable idempotency", async () => {
    // 1. Verify FORCE ROW LEVEL SECURITY on sync tables
    const rlsRes = await adminPool.query<{
      relname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>(
      `SELECT relname, relrowsecurity, relforcerowsecurity
       FROM pg_class
       WHERE relname IN ('sync_envelopes', 'sync_idempotency')
       ORDER BY relname`,
    );
    expect(rlsRes.rows).toEqual([
      { relname: "sync_envelopes", relrowsecurity: true, relforcerowsecurity: true },
      { relname: "sync_idempotency", relrowsecurity: true, relforcerowsecurity: true },
    ]);

    // 2. Rejects forbidden raw secret / metadata before touching DB
    await expect(
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "bad-1",
        origin: "gateway",
        idempotencyKey: "pg-bad-1",
        ifMatchRevision: null,
        rawDomainInput: {
          id: "bad-1",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
          raw_secret: "sk-or-v1-leaked",
        },
      }),
    ).rejects.toThrow(SyncError);

    // 3. Concurrent initial creation race: exactly 1 succeeds (201), 1 fails closed (409)
    const raceCreate = await Promise.allSettled([
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "default",
        origin: "gateway",
        idempotencyKey: "pg-race-create-1",
        ifMatchRevision: null,
        rawDomainInput: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "default",
        origin: "cloud",
        idempotencyKey: "pg-race-create-2",
        ifMatchRevision: null,
        rawDomainInput: {
          id: "default",
          policy_mode: "free_only",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    ]);
    const createOk = raceCreate.filter((r) => r.status === "fulfilled");
    const createErr = raceCreate.filter((r) => r.status === "rejected");
    expect(createOk.length).toBe(1);
    expect(createErr.length).toBe(1);
    expect((createErr[0] as PromiseRejectedResult).reason).toBeInstanceOf(SyncError);
    expect(((createErr[0] as PromiseRejectedResult).reason as SyncError).statusCode).toBe(409);

    const winnerKey =
      createOk[0].status === "fulfilled" ? createOk[0].value.envelope.idempotency_key : "";

    // 4. Durable idempotency replay for winner key
    const replay = await store.putEnvelope({
      userId: USER_A,
      resourceType: "routing_profile",
      resourceId: "default",
      origin: winnerKey === "pg-race-create-1" ? "gateway" : "cloud",
      idempotencyKey: winnerKey,
      ifMatchRevision: null,
      rawDomainInput: {
        id: "default",
        policy_mode: winnerKey === "pg-race-create-1" ? "free_first" : "free_only",
        paid_fallback_permitted: false,
        strict_budget: true,
      },
    });
    expect(replay.replayed).toBe(true);
    expect(replay.envelope.revision).toBe(1);

    // 5. Conflicting idempotency reuse -> 409 IDEMPOTENCY_CONFLICT
    await expect(
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "default",
        origin: "gateway",
        idempotencyKey: winnerKey,
        ifMatchRevision: 1,
        rawDomainInput: {
          id: "default",
          policy_mode: "explicit_paid",
          paid_fallback_permitted: true,
          strict_budget: false,
        },
      }),
    ).rejects.toMatchObject({ statusCode: 409, code: "IDEMPOTENCY_CONFLICT" });

    // 6. Cross-tenant RLS isolation (negative test under orp_app)
    const userBRead = await store.getEnvelope({
      userId: USER_B,
      resourceType: "routing_profile",
      resourceId: "default",
    });
    expect(userBRead).toBeNull();

    const noContextClient = await appPool.connect();
    try {
      const bareSelect = await noContextClient.query(`SELECT * FROM public.sync_envelopes`);
      expect(bareSelect.rowCount).toBe(0);
    } finally {
      noContextClient.release();
    }

    // 7. Concurrent update race with If-Match: 1 -> 1 succeeds (rev 2), 1 fails (412)
    const raceUpdate = await Promise.allSettled([
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "default",
        origin: "gateway",
        idempotencyKey: "pg-upd-1",
        ifMatchRevision: 1,
        rawDomainInput: {
          id: "default",
          policy_mode: "free_only",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "default",
        origin: "desktop",
        idempotencyKey: "pg-upd-2",
        ifMatchRevision: 1,
        rawDomainInput: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    ]);
    expect(raceUpdate.filter((r) => r.status === "fulfilled").length).toBe(1);
    const updateErr = raceUpdate.filter((r) => r.status === "rejected");
    expect(updateErr.length).toBe(1);
    expect(((updateErr[0] as PromiseRejectedResult).reason as SyncError).statusCode).toBe(412);

    // 8. Soft delete tombstone at rev 2 -> rev 3
    const deleted = await store.deleteEnvelope({
      userId: USER_A,
      resourceType: "routing_profile",
      resourceId: "default",
      origin: "cloud",
      idempotencyKey: "pg-del-3",
      ifMatchRevision: 2,
    });
    expect(deleted.envelope.revision).toBe(3);
    expect(deleted.envelope.deleted_at).not.toBeNull();

    // 9. Missing If-Match on tombstoned resource -> 428; stale If-Match -> 412
    await expect(
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "default",
        origin: "cloud",
        idempotencyKey: "pg-resurrect-missing",
        ifMatchRevision: null,
        rawDomainInput: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    ).rejects.toMatchObject({ statusCode: 428, code: "PRECONDITION_REQUIRED" });

    await expect(
      store.putEnvelope({
        userId: USER_A,
        resourceType: "routing_profile",
        resourceId: "default",
        origin: "cloud",
        idempotencyKey: "pg-resurrect-stale",
        ifMatchRevision: 2,
        rawDomainInput: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    ).rejects.toMatchObject({ statusCode: 412, code: "PRECONDITION_FAILED" });
  });
});
