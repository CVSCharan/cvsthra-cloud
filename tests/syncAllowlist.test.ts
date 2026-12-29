import { describe, expect, test } from "bun:test";
import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";
import fs from "node:fs";
import path from "node:path";
import { buildAllowlistedSyncEnvelope } from "../src/contracts/syncAllowlist";

const SyncSchema = JSON.parse(
  fs.readFileSync(
    path.resolve(import.meta.dir, "../contracts/schemas/sync-envelope.schema.json"),
    "utf8",
  ),
);

describe("Phase 1B.3 S1 — Allowlisted SyncEnvelope Domain Serializer", () => {
  test("serializes only allowlisted fields and strips raw secrets/camelCase/metadata before schema validation", () => {
    const ajv = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true });
    addFormats(ajv);
    const validate = ajv.compile(SyncSchema);

    const envelope = buildAllowlistedSyncEnvelope({
      resource_type: "routing_profile",
      resource_id: "free-first-default",
      revision: 3,
      updated_at: "2026-12-29T04:00:00.000Z",
      origin: "gateway",
      idempotency_key: "sync-op-allowlist-1",
      rawDomainInput: {
        id: "free-first-default",
        policy_mode: "free_first",
        paid_fallback_permitted: false,
        strict_budget: true,
        primary_model: "openrouter/free",
        // Attempting to smuggle secrets, camelCase aliases, and arbitrary metadata
        api_key: "sk-or-v1-should-never-appear",
        accessToken: "oauth-should-never-appear",
        metadata: { description: "secret-in-metadata" },
      },
    });

    expect(validate(envelope)).toBe(true);
    const serialized = JSON.stringify(envelope);
    expect(serialized).not.toContain("sk-or-v1-should-never-appear");
    expect(serialized).not.toContain("oauth-should-never-appear");
    expect(serialized).not.toContain("secret-in-metadata");
    expect("api_key" in envelope.payload).toBe(false);
    expect("accessToken" in envelope.payload).toBe(false);
    expect("metadata" in envelope.payload).toBe(false);
  });

  test("rejects invalid domain field types fail-closed", () => {
    expect(() =>
      buildAllowlistedSyncEnvelope({
        resource_type: "routing_profile",
        resource_id: "free-first-default",
        revision: 1,
        updated_at: "2026-12-29T04:00:00.000Z",
        origin: "cloud",
        idempotency_key: "sync-op-bad-1",
        rawDomainInput: {
          id: "free-first-default",
          policy_mode: "invalid_mode",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    ).toThrow();
  });
});
