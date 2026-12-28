import { describe, expect, test } from "bun:test";
import { assertSafeTestResetTarget } from "../scripts/run-pg-tests";

describe("PostgreSQL test reset safety guard", () => {
  test("accepts explicit disposable local/CI test database with authorization", () => {
    expect(() =>
      assertSafeTestResetTarget("postgres://postgres:pw@127.0.0.1:5432/orp_test", {
        ALLOW_DESTRUCTIVE_PG_TEST_RESET: "1",
      }),
    ).not.toThrow();

    expect(() =>
      assertSafeTestResetTarget("postgres://postgres:pw@127.0.0.1:5432/orp_test", {
        CI: "true",
      }),
    ).not.toThrow();
  });

  test("refuses non-test database names, remote/production hosts, DATABASE_URL matches, and missing opt-in", () => {
    expect(() =>
      assertSafeTestResetTarget("postgres://user:pw@ep-prod-123.neon.tech:5432/orp_test", {
        ALLOW_DESTRUCTIVE_PG_TEST_RESET: "1",
      }),
    ).toThrow(/not an allowed local\/CI test host/i);

    expect(() =>
      assertSafeTestResetTarget("postgres://postgres:pw@127.0.0.1:5432/cvsthra_prod", {
        ALLOW_DESTRUCTIVE_PG_TEST_RESET: "1",
      }),
    ).toThrow(/not an explicitly named disposable test database/i);

    expect(() =>
      assertSafeTestResetTarget("postgres://postgres:pw@127.0.0.1:5432/orp_test", {
        DATABASE_URL: "postgres://postgres:pw@127.0.0.1:5432/orp_test",
        ALLOW_DESTRUCTIVE_PG_TEST_RESET: "1",
      }),
    ).toThrow(/matches DATABASE_URL/i);

    expect(() =>
      assertSafeTestResetTarget("postgres://postgres:pw@127.0.0.1:5432/orp_test", {}),
    ).toThrow(/ALLOW_DESTRUCTIVE_PG_TEST_RESET=1/i);
  });
});
