import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

const SchemaDir = path.resolve(import.meta.dir, "../contracts/schemas");

const ProviderAccountZ = z
  .object({
    contract_version: z.literal("1.0.0"),
    id: z.string().min(1).max(128),
    provider: z.string().min(1).max(64),
    auth_type: z.enum(["api_key", "oauth", "cli_session"]),
    billing_class: z.enum([
      "local_inference",
      "free_inference",
      "promotional_credit",
      "free_trial",
      "byok",
    ]),
    status: z.enum(["active", "disabled", "revoked"]),
    priority: z.number().int().min(0).max(10000).optional(),
    credential_present: z.boolean(),
    credential_hint: z.string().max(32).optional(),
    health_status: z.enum(["healthy", "degraded", "cooldown", "auth_error", "restricted"]).optional(),
    updated_at: z.string().datetime(),
  })
  .strict();

const UsageSnapshotZ = z
  .object({
    contract_version: z.literal("1.0.0"),
    surface: z.enum(["gateway", "cloud"]),
    month: z.string().regex(/^\d{4}-\d{2}$/),
    spent_usd: z.number().min(0),
    reserved_active_usd: z.number().min(0),
    unknown_cost_held_usd: z.number().min(0),
    unknown_cost_count: z.number().int().min(0),
    hard_cap_usd: z.number().min(0),
    observed_at: z.string().datetime(),
  })
  .strict();

describe("Canonical shared JSON Schemas (Phase 1B.1)", () => {
  test("all 5 shared JSON Schemas exist, are strict (additionalProperties: false), and forbid raw secrets", () => {
    const expected = [
      "provider-account.schema.json",
      "routing-profile.schema.json",
      "usage-snapshot.schema.json",
      "sync-envelope.schema.json",
      "error-envelope.schema.json",
    ];
    for (const name of expected) {
      const schema = JSON.parse(fs.readFileSync(path.join(SchemaDir, name), "utf8")) as Record<
        string,
        unknown
      >;
      expect(schema.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
      expect(schema.additionalProperties).toBe(false);
      const props = (schema.properties ?? {}) as Record<string, unknown>;
      expect("api_key" in props).toBe(false);
      expect("raw_secret" in props).toBe(false);
      expect("refresh_token" in props).toBe(false);
    }
  });

  test("positive and negative fixtures validate strict boundaries and reject raw credentials", () => {
    expect(
      ProviderAccountZ.safeParse({
        contract_version: "1.0.0",
        id: "openrouter:default",
        provider: "openrouter",
        auth_type: "api_key",
        billing_class: "free_inference",
        status: "active",
        credential_present: true,
        credential_hint: "sk-o••••1234",
        updated_at: "2026-12-28T10:00:00.000Z",
      }).success
    ).toBe(true);

    // Unknown/secret field must fail strict validation
    expect(
      ProviderAccountZ.safeParse({
        contract_version: "1.0.0",
        id: "openrouter:default",
        provider: "openrouter",
        auth_type: "api_key",
        billing_class: "free_inference",
        status: "active",
        credential_present: true,
        api_key: "never-sync-raw-key",
        updated_at: "2026-12-28T10:00:00.000Z",
      }).success
    ).toBe(false);

    expect(
      UsageSnapshotZ.safeParse({
        contract_version: "1.0.0",
        surface: "gateway",
        month: "2026-12",
        spent_usd: 1.25,
        reserved_active_usd: 0.05,
        unknown_cost_held_usd: 0.4,
        unknown_cost_count: 1,
        hard_cap_usd: 15.0,
        observed_at: "2026-12-28T10:00:00.000Z",
      }).success
    ).toBe(true);
  });
});
