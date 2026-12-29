import { spawnSync } from "node:child_process";
import { Pool } from "pg";

const PG_TEST_FILES = [
  "tests/postgresBudget.test.ts",
  "tests/postgresDemoPool.test.ts",
  "tests/postgresConversations.test.ts",
  "tests/postgresIdentity.test.ts",
  "tests/postgresMigrations.test.ts",
  "tests/postgresDeviceIdentity.test.ts",
  "tests/postgresDeviceAuth.test.ts",
  "tests/postgresSync.test.ts",
];

const ALLOWED_TEST_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "postgres"]);

export function assertSafeTestResetTarget(
  connectionString: string,
  env: Record<string, string | undefined> = process.env,
): void {
  let parsed: URL;
  try {
    parsed = new URL(connectionString);
  } catch {
    throw new Error("Refusing destructive reset: TEST_POSTGRES_URL is not a valid URL.");
  }

  if (env.DATABASE_URL && env.DATABASE_URL.trim() === connectionString.trim()) {
    throw new Error("Refusing destructive reset: TEST_POSTGRES_URL matches DATABASE_URL.");
  }

  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_TEST_HOSTS.has(host)) {
    throw new Error(
      `Refusing destructive reset: host "${host}" is not an allowed local/CI test host.`,
    );
  }

  const dbName = parsed.pathname.replace(/^\/+/, "");
  if (!/(^|_)(test|ci_sim)($|_)/i.test(dbName) && !/orp_test/i.test(dbName)) {
    throw new Error(
      `Refusing destructive reset: database "${dbName}" is not an explicitly named disposable test database.`,
    );
  }

  const explicitAllow = env.ALLOW_DESTRUCTIVE_PG_TEST_RESET === "1" || env.CI === "true";
  if (!explicitAllow) {
    throw new Error(
      "Refusing destructive reset: set ALLOW_DESTRUCTIVE_PG_TEST_RESET=1 (or CI=true) to authorize resetting the disposable test database.",
    );
  }
}

async function resetSharedPostgresDb(connectionString: string) {
  assertSafeTestResetTarget(connectionString);
  const pool = new Pool({ connectionString });
  try {
    await pool.query(`
      DROP SCHEMA IF EXISTS cvsthra_auth CASCADE;
      DROP SCHEMA IF EXISTS public CASCADE;
      CREATE SCHEMA public;
      GRANT USAGE ON SCHEMA public TO PUBLIC;
      DROP SCHEMA IF EXISTS drizzle CASCADE;
      DROP ROLE IF EXISTS orp_app;
      DROP ROLE IF EXISTS orp_auth_lookup;
    `);
  } finally {
    await pool.end();
  }
}

if (import.meta.main) {
  const testPostgresUrl = process.env.TEST_POSTGRES_URL?.trim() || "";

  for (const file of PG_TEST_FILES) {
    if (testPostgresUrl) {
      await resetSharedPostgresDb(testPostgresUrl);
    }
    console.log(`\n==> Running ${file} (sequential Postgres suite)`);
    const result = spawnSync("bun", ["test", file], {
      stdio: "inherit",
      env: process.env,
    });
    if (result.status !== 0) {
      console.error(`PostgreSQL test suite failed: ${file} (exit ${result.status ?? 1})`);
      process.exit(result.status ?? 1);
    }
  }

  console.log("\nAll 5 PostgreSQL integration suites passed sequentially.");
}
