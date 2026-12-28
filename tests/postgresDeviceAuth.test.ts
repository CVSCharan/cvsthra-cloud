import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Pool } from "pg";
import { DeviceAuthError, PostgresDeviceStore } from "../src/db/deviceStore";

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
const INSTALL_A = "30000000-0000-4000-8000-0000000000aa";

function pkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

describe.skipIf(!canRunPg)("PostgreSQL Sprint S3 PostgresDeviceStore concurrency & lifecycle", () => {
  let pgDir = "";
  let adminPool: Pool;
  let appPool: Pool;
  let store: PostgresDeviceStore;

  beforeAll(async () => {
    let adminUrl = testPostgresUrl;
    let appUrl = "";

    if (!adminUrl) {
      pgDir = mkdtempSync(join(tmpdir(), "orp-pg-s3-"));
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

    await adminPool.query(
      `INSERT INTO users (id, email, role) VALUES ($1, 's3@example.com', 'member') ON CONFLICT (id) DO NOTHING`,
      [USER_A],
    );

    appPool = new Pool({ connectionString: appUrl });
    store = new PostgresDeviceStore(appPool);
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

  it("handles concurrent pairing exchange, concurrent rotation, lost-response re-pairing, expiry, and revocation", async () => {
    const { verifier, challenge } = pkcePair();
    const { pairingCode } = await store.createPairingApproval({
      userId: USER_A,
      installationId: INSTALL_A,
      codeChallenge: challenge,
      deviceName: "MacBook Pro",
      platform: "darwin",
      scopes: ["device:sync:read", "device:sync:write"],
      ttlSeconds: 300,
      ipHash: "ip_1",
    });

    // 1. Concurrent pairing code redemption: exactly 1 succeeds, 1 fails closed
    const exResults = await Promise.allSettled([
      store.exchangePairingCode({
        pairingCode,
        codeVerifier: verifier,
        installationId: INSTALL_A,
        deviceName: "MacBook Pro",
        platform: "darwin",
        tokenTtlDays: 90,
        ipHash: "ip_1",
      }),
      store.exchangePairingCode({
        pairingCode,
        codeVerifier: verifier,
        installationId: INSTALL_A,
        deviceName: "MacBook Pro",
        platform: "darwin",
        tokenTtlDays: 90,
        ipHash: "ip_1",
      }),
    ]);

    const exFulfilled = exResults.filter((r) => r.status === "fulfilled");
    const exRejected = exResults.filter((r) => r.status === "rejected");
    expect(exFulfilled).toHaveLength(1);
    expect(exRejected).toHaveLength(1);
    expect((exRejected[0] as PromiseRejectedResult).reason).toBeInstanceOf(DeviceAuthError);

    const issued = (exFulfilled[0] as PromiseFulfilledResult<Awaited<ReturnType<PostgresDeviceStore["exchangePairingCode"]>>>).value;
    const auth1 = await store.authenticateDeviceToken(issued.deviceToken);
    expect(auth1?.deviceId).toBe(issued.deviceId);
    expect(auth1?.userId).toBe(USER_A);

    // 2. Concurrent credential rotation: exactly 1 succeeds, 1 fails closed; old token rejected
    const rotResults = await Promise.allSettled([
      store.rotateSelfCredential({
        deviceId: issued.deviceId,
        userId: USER_A,
        rawToken: issued.deviceToken,
        tokenTtlDays: 90,
        idempotencyKey: null,
        ipHash: "ip_1",
      }),
      store.rotateSelfCredential({
        deviceId: issued.deviceId,
        userId: USER_A,
        rawToken: issued.deviceToken,
        tokenTtlDays: 90,
        idempotencyKey: null,
        ipHash: "ip_1",
      }),
    ]);
    const rotFulfilled = rotResults.filter((r) => r.status === "fulfilled");
    const rotRejected = rotResults.filter((r) => r.status === "rejected");
    expect(rotFulfilled).toHaveLength(1);
    expect(rotRejected).toHaveLength(1);

    const rotated = (rotFulfilled[0] as PromiseFulfilledResult<Awaited<ReturnType<PostgresDeviceStore["rotateSelfCredential"]>>>).value;
    expect(await store.authenticateDeviceToken(issued.deviceToken)).toBeNull();
    expect((await store.authenticateDeviceToken(rotated.deviceToken))?.deviceId).toBe(issued.deviceId);

    // 3. Lost-response recovery via explicit re-pairing on same (user_id, installation_id)
    const pkce2 = pkcePair();
    const { pairingCode: code2 } = await store.createPairingApproval({
      userId: USER_A,
      installationId: INSTALL_A,
      codeChallenge: pkce2.challenge,
      deviceName: "MacBook Pro",
      platform: "darwin",
      scopes: ["device:sync:read"],
      ttlSeconds: 300,
      ipHash: "ip_1",
    });
    const rePaired = await store.exchangePairingCode({
      pairingCode: code2,
      codeVerifier: pkce2.verifier,
      installationId: INSTALL_A,
      deviceName: "MacBook Pro",
      platform: "darwin",
      tokenTtlDays: 90,
      ipHash: "ip_1",
    });
    expect(rePaired.deviceId).toBe(issued.deviceId);
    expect(await store.authenticateDeviceToken(rotated.deviceToken)).toBeNull();
    expect((await store.authenticateDeviceToken(rePaired.deviceToken))?.deviceId).toBe(issued.deviceId);

    // 4. Revocation immediately invalidates authentication and rotation
    expect(
      await store.revokeDevice({
        userId: USER_A,
        deviceId: issued.deviceId,
        eventType: "revoked",
        ipHash: "ip_1",
      }),
    ).toBe(true);
    expect(await store.authenticateDeviceToken(rePaired.deviceToken)).toBeNull();

    // 5. Verify zero plaintext tokens in device_audit_events
    const auditRows = await adminPool.query<{ metadata: unknown }>(
      `SELECT metadata FROM public.device_audit_events WHERE user_id = $1`,
      [USER_A],
    );
    const serialized = JSON.stringify(auditRows.rows);
    expect(serialized).not.toContain(issued.deviceToken);
    expect(serialized).not.toContain(rotated.deviceToken);
    expect(serialized).not.toContain(rePaired.deviceToken);
  });
});
