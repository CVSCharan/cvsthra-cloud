import { spawnSync } from "node:child_process";

const PG_TEST_FILES = [
  "tests/postgresBudget.test.ts",
  "tests/postgresDemoPool.test.ts",
  "tests/postgresConversations.test.ts",
  "tests/postgresIdentity.test.ts",
  "tests/postgresMigrations.test.ts",
];

for (const file of PG_TEST_FILES) {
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
