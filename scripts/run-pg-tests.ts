import { spawnSync } from "node:child_process";
import { Pool } from "pg";

const PG_TEST_FILES = [
  "tests/postgresBudget.test.ts",
  "tests/postgresDemoPool.test.ts",
  "tests/postgresConversations.test.ts",
  "tests/postgresIdentity.test.ts",
  "tests/postgresMigrations.test.ts",
];

async function resetSharedPostgresDb(connectionString: string) {
  const pool = new Pool({ connectionString });
  try {
    await pool.query(`
      DROP SCHEMA IF EXISTS public CASCADE;
      CREATE SCHEMA public;
      DROP SCHEMA IF EXISTS drizzle CASCADE;
      DROP ROLE IF EXISTS orp_app;
    `);
  } finally {
    await pool.end();
  }
}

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
