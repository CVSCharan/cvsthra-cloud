import { z } from "zod";

export const SYNC_CONTRACT_VERSION = "1.0.0" as const;

export const RoutingProfileSyncPayloadZ = z
  .object({
    id: z.string().min(1).max(64),
    policy_mode: z.enum(["free_only", "free_first", "explicit_paid"]),
    paid_fallback_permitted: z.boolean(),
    strict_budget: z.boolean(),
    allowed_providers: z.array(z.string().min(1)).nullable().optional(),
    primary_model: z.string().nullable().optional(),
    fallback_models: z.array(z.string().min(1)).max(3).optional(),
  })
  .strict();

export const ProjectMetadataSyncPayloadZ = z
  .object({
    id: z.string().min(1).max(128),
    name: z.string().min(1).max(120),
    default_model: z.string().nullable().optional(),
  })
  .strict();

export const UsageSummarySyncPayloadZ = z
  .object({
    surface: z.enum(["gateway", "cloud"]),
    month: z.string().regex(/^[0-9]{4}-[0-9]{2}$/),
    spent_usd: z.number().min(0),
    reserved_active_usd: z.number().min(0),
    unknown_cost_held_usd: z.number().min(0),
    unknown_cost_count: z.number().int().min(0),
    hard_cap_usd: z.number().min(0),
  })
  .strict();

export type AllowedSyncResourceType = "routing_profile" | "project" | "usage_snapshot";

export interface SyncEnvelope {
  contract_version: "1.0.0";
  resource_type: AllowedSyncResourceType;
  resource_id: string;
  revision: number;
  updated_at: string;
  deleted_at: string | null;
  origin: "gateway" | "cloud" | "desktop";
  idempotency_key: string;
  payload: Record<string, unknown>;
}

/**
 * Explicit allowlisted domain serializer for outbound SyncEnvelopes.
 * Never passes through raw provider objects, credential fields, or arbitrary metadata.
 */
export function buildAllowlistedSyncEnvelope(input: {
  resource_type: AllowedSyncResourceType;
  resource_id: string;
  revision: number;
  updated_at: string;
  deleted_at?: string | null;
  origin: "gateway" | "cloud" | "desktop";
  idempotency_key: string;
  rawDomainInput: Record<string, unknown>;
}): SyncEnvelope {
  let payload: Record<string, unknown>;

  if (input.resource_type === "routing_profile") {
    const r = input.rawDomainInput;
    payload = RoutingProfileSyncPayloadZ.parse({
      id: r.id,
      policy_mode: r.policy_mode,
      paid_fallback_permitted: r.paid_fallback_permitted,
      strict_budget: r.strict_budget,
      ...(r.allowed_providers !== undefined ? { allowed_providers: r.allowed_providers } : {}),
      ...(r.primary_model !== undefined ? { primary_model: r.primary_model } : {}),
      ...(r.fallback_models !== undefined ? { fallback_models: r.fallback_models } : {}),
    });
  } else if (input.resource_type === "project") {
    const r = input.rawDomainInput;
    payload = ProjectMetadataSyncPayloadZ.parse({
      id: r.id,
      name: r.name,
      ...(r.default_model !== undefined ? { default_model: r.default_model } : {}),
    });
  } else {
    const r = input.rawDomainInput;
    payload = UsageSummarySyncPayloadZ.parse({
      surface: r.surface,
      month: r.month,
      spent_usd: r.spent_usd,
      reserved_active_usd: r.reserved_active_usd,
      unknown_cost_held_usd: r.unknown_cost_held_usd,
      unknown_cost_count: r.unknown_cost_count,
      hard_cap_usd: r.hard_cap_usd,
    });
  }

  return {
    contract_version: SYNC_CONTRACT_VERSION,
    resource_type: input.resource_type,
    resource_id: input.resource_id,
    revision: input.revision,
    updated_at: input.updated_at,
    deleted_at: input.deleted_at ?? null,
    origin: input.origin,
    idempotency_key: input.idempotency_key,
    payload,
  };
}
