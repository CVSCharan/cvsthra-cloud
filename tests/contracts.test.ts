import { describe, expect, test } from "bun:test";
import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { buildManifestObject } from "../scripts/build-contract-manifest";
import { buildOpenApiSpec } from "../src/api/docs";

const ContractsDir = path.resolve(import.meta.dir, "../contracts");
const SchemaDir = path.join(ContractsDir, "schemas");
const FixturesPath = path.join(ContractsDir, "fixtures/canonical-fixtures.json");
const ManifestPath = path.join(ContractsDir, "manifest.json");

const EXPECTED_SCHEMAS = [
  "provider-account.schema.json",
  "routing-profile.schema.json",
  "usage-snapshot.schema.json",
  "sync-envelope.schema.json",
  "error-envelope.schema.json",
] as const;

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

function createAjvValidator() {
  const ajv = new Ajv2020({
    allErrors: true,
    strict: true,
    allowUnionTypes: true,
    coerceTypes: false,
    removeAdditional: false,
  });
  addFormats(ajv);
  return ajv;
}

describe("Canonical shared JSON Schemas (Phase 1B.1)", () => {
  test("all 5 shared JSON Schemas exist, are strict Draft 2020-12, and forbid raw secrets", () => {
    const ajv = createAjvValidator();
    for (const name of EXPECTED_SCHEMAS) {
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
      expect(() => ajv.compile(schema)).not.toThrow();
    }
  });

  test("contracts/manifest.json matches deterministic SHA-256 checksums", () => {
    const manifestOnDisk = JSON.parse(fs.readFileSync(ManifestPath, "utf8"));
    const computed = buildManifestObject();
    expect(manifestOnDisk).toEqual(computed);
  });

  test("canonical-fixtures.json validates identically under Ajv2020", () => {
    const ajv = createAjvValidator();
    const validators = new Map<string, ReturnType<Ajv2020["compile"]>>();
    for (const name of EXPECTED_SCHEMAS) {
      const schema = JSON.parse(fs.readFileSync(path.join(SchemaDir, name), "utf8"));
      validators.set(name, ajv.compile(schema));
    }

    const corpus = JSON.parse(fs.readFileSync(FixturesPath, "utf8")) as {
      contract_version: string;
      fixtures: Array<{
        id: string;
        schema: string;
        valid: boolean;
        data: unknown;
      }>;
    };

    expect(corpus.contract_version).toBe("1.0.0");
    expect(corpus.fixtures.length).toBeGreaterThanOrEqual(15);

    for (const fixture of corpus.fixtures) {
      const validate = validators.get(fixture.schema);
      expect(validate).toBeDefined();
      const result = validate!(fixture.data);
      expect(result).toBe(fixture.valid);
    }
  });

  test("OpenAPI ErrorEnvelope matches canonical error-envelope.schema.json", () => {
    const canonical = JSON.parse(
      fs.readFileSync(path.join(SchemaDir, "error-envelope.schema.json"), "utf8")
    ) as {
      additionalProperties: boolean;
      required: string[];
      properties: Record<string, unknown>;
    };
    const spec = buildOpenApiSpec("http://localhost:3000");
    const openApiError = spec.components.schemas.ErrorEnvelope;

    expect(openApiError.additionalProperties).toBe(canonical.additionalProperties);
    expect(openApiError.required).toEqual(canonical.required);
    expect(Object.keys(openApiError.properties).sort()).toEqual(
      Object.keys(canonical.properties).sort()
    );
  });

  test("Zod parity for ProviderAccount and UsageSnapshot", () => {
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
