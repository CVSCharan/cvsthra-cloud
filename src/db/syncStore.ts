import { createHash } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { ZodError } from "zod";
import {
  type AllowedSyncResourceType,
  ProjectMetadataSyncPayloadZ,
  RoutingProfileSyncPayloadZ,
  type SyncEnvelope,
  UsageSummarySyncPayloadZ,
  buildAllowlistedSyncEnvelope,
} from "../contracts/syncAllowlist";

export type SyncOrigin = "gateway" | "cloud" | "desktop";

export class SyncError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
    public readonly code: string,
    public readonly retryable = false,
  ) {
    super(message);
  }
}

export interface PutSyncInput {
  userId: string;
  resourceType: AllowedSyncResourceType;
  resourceId: string;
  origin: SyncOrigin;
  idempotencyKey: string;
  ifMatchRevision: number | null;
  rawDomainInput: Record<string, unknown>;
}

export interface DeleteSyncInput {
  userId: string;
  resourceType: AllowedSyncResourceType;
  resourceId: string;
  origin: SyncOrigin;
  idempotencyKey: string;
  ifMatchRevision: number | null;
}

export interface SyncMutationResult {
  statusCode: 200 | 201;
  envelope: SyncEnvelope;
  replayed: boolean;
}

export interface SyncStore {
  getEnvelope(input: {
    userId: string;
    resourceType: AllowedSyncResourceType;
    resourceId: string;
  }): Promise<SyncEnvelope | null>;

  putEnvelope(input: PutSyncInput): Promise<SyncMutationResult>;

  deleteEnvelope(input: DeleteSyncInput): Promise<SyncMutationResult>;
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(",")}}`;
}

function computeRequestHash(input: {
  method: "PUT" | "DELETE";
  resourceType: AllowedSyncResourceType;
  resourceId: string;
  origin: SyncOrigin;
  ifMatchRevision: number | null;
  payload: Record<string, unknown> | null;
}): Buffer {
  const canonical = stableStringify({
    method: input.method,
    resourceType: input.resourceType,
    resourceId: input.resourceId,
    origin: input.origin,
    ifMatchRevision: input.ifMatchRevision,
    payload: input.payload,
  });
  return createHash("sha256").update(canonical, "utf8").digest();
}

function validateAllowlistedPayload(input: {
  resourceType: AllowedSyncResourceType;
  resourceId: string;
  origin: SyncOrigin;
  idempotencyKey: string;
  rawDomainInput: Record<string, unknown>;
}): SyncEnvelope {
  try {
    if (input.resourceType === "routing_profile") {
      RoutingProfileSyncPayloadZ.parse(input.rawDomainInput);
    } else if (input.resourceType === "project") {
      ProjectMetadataSyncPayloadZ.parse(input.rawDomainInput);
    } else {
      UsageSummarySyncPayloadZ.parse(input.rawDomainInput);
    }
    return buildAllowlistedSyncEnvelope({
      resource_type: input.resourceType,
      resource_id: input.resourceId,
      revision: 1,
      updated_at: new Date().toISOString(),
      deleted_at: null,
      origin: input.origin,
      idempotency_key: input.idempotencyKey,
      rawDomainInput: input.rawDomainInput,
    });
  } catch (err) {
    if (err instanceof ZodError) {
      throw new SyncError(
        `Sync payload failed allowlist validation: ${err.issues.map((i) => i.message).join("; ")}`,
        400,
        "INVALID_SYNC_PAYLOAD",
      );
    }
    throw err;
  }
}

const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

export class InMemorySyncStore implements SyncStore {
  private readonly envelopes = new Map<string, SyncEnvelope>();
  private readonly idempotency = new Map<
    string,
    { requestHashHex: string; statusCode: 200 | 201; envelope: SyncEnvelope; expiresAtMs: number }
  >();

  private envKey(userId: string, resourceType: AllowedSyncResourceType, resourceId: string): string {
    return `${userId}:${resourceType}:${resourceId}`;
  }

  private idemKey(userId: string, idempotencyKey: string): string {
    return `${userId}:${idempotencyKey}`;
  }

  async getEnvelope(input: {
    userId: string;
    resourceType: AllowedSyncResourceType;
    resourceId: string;
  }): Promise<SyncEnvelope | null> {
    const found = this.envelopes.get(
      this.envKey(input.userId, input.resourceType, input.resourceId),
    );
    return found ? structuredClone(found) : null;
  }

  async putEnvelope(input: PutSyncInput): Promise<SyncMutationResult> {
    const validated = validateAllowlistedPayload({
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      origin: input.origin,
      idempotencyKey: input.idempotencyKey,
      rawDomainInput: input.rawDomainInput,
    });

    const reqHashHex = computeRequestHash({
      method: "PUT",
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      origin: input.origin,
      ifMatchRevision: input.ifMatchRevision,
      payload: validated.payload,
    }).toString("hex");

    const idemKey = this.idemKey(input.userId, input.idempotencyKey);
    const existingIdem = this.idempotency.get(idemKey);
    if (existingIdem && existingIdem.expiresAtMs > Date.now()) {
      if (existingIdem.requestHashHex !== reqHashHex) {
        throw new SyncError(
          "Idempotency-Key reused with different request parameters.",
          409,
          "IDEMPOTENCY_CONFLICT",
        );
      }
      return {
        statusCode: existingIdem.statusCode,
        envelope: structuredClone(existingIdem.envelope),
        replayed: true,
      };
    }

    const key = this.envKey(input.userId, input.resourceType, input.resourceId);
    const current = this.envelopes.get(key);
    let statusCode: 200 | 201;
    let nextRevision: number;

    if (!current) {
      if (input.ifMatchRevision !== null && input.ifMatchRevision !== 0) {
        throw new SyncError(
          "Precondition failed: resource does not exist for given If-Match revision.",
          412,
          "PRECONDITION_FAILED",
        );
      }
      statusCode = 201;
      nextRevision = 1;
    } else {
      if (input.ifMatchRevision === null) {
        throw new SyncError(
          `Precondition required: provide If-Match="${current.revision}".`,
          428,
          "PRECONDITION_REQUIRED",
        );
      }
      if (input.ifMatchRevision !== current.revision) {
        throw new SyncError(
          `Precondition failed: expected If-Match="${current.revision}".`,
          412,
          "PRECONDITION_FAILED",
        );
      }
      statusCode = 200;
      nextRevision = current.revision + 1;
    }

    const envelope: SyncEnvelope = {
      ...validated,
      revision: nextRevision,
      updated_at: new Date().toISOString(),
      deleted_at: null,
    };

    this.envelopes.set(key, structuredClone(envelope));
    this.idempotency.set(idemKey, {
      requestHashHex: reqHashHex,
      statusCode,
      envelope: structuredClone(envelope),
      expiresAtMs: Date.now() + IDEMPOTENCY_TTL_MS,
    });

    return { statusCode, envelope, replayed: false };
  }

  async deleteEnvelope(input: DeleteSyncInput): Promise<SyncMutationResult> {
    const reqHashHex = computeRequestHash({
      method: "DELETE",
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      origin: input.origin,
      ifMatchRevision: input.ifMatchRevision,
      payload: null,
    }).toString("hex");

    const idemKey = this.idemKey(input.userId, input.idempotencyKey);
    const existingIdem = this.idempotency.get(idemKey);
    if (existingIdem && existingIdem.expiresAtMs > Date.now()) {
      if (existingIdem.requestHashHex !== reqHashHex) {
        throw new SyncError(
          "Idempotency-Key reused with different request parameters.",
          409,
          "IDEMPOTENCY_CONFLICT",
        );
      }
      return {
        statusCode: existingIdem.statusCode,
        envelope: structuredClone(existingIdem.envelope),
        replayed: true,
      };
    }

    const key = this.envKey(input.userId, input.resourceType, input.resourceId);
    const current = this.envelopes.get(key);
    if (!current) {
      throw new SyncError("Sync resource not found.", 404, "NOT_FOUND");
    }
    if (input.ifMatchRevision === null) {
      throw new SyncError(
        `Precondition required: provide If-Match="${current.revision}".`,
        428,
        "PRECONDITION_REQUIRED",
      );
    }
    if (input.ifMatchRevision !== current.revision) {
      throw new SyncError(
        `Precondition failed: expected If-Match="${current.revision}".`,
        412,
        "PRECONDITION_FAILED",
      );
    }

    const now = new Date().toISOString();
    const envelope: SyncEnvelope = {
      ...current,
      revision: current.revision + 1,
      updated_at: now,
      deleted_at: now,
      origin: input.origin,
      idempotency_key: input.idempotencyKey,
    };

    this.envelopes.set(key, structuredClone(envelope));
    this.idempotency.set(idemKey, {
      requestHashHex: reqHashHex,
      statusCode: 200,
      envelope: structuredClone(envelope),
      expiresAtMs: Date.now() + IDEMPOTENCY_TTL_MS,
    });

    return { statusCode: 200, envelope, replayed: false };
  }
}

interface SyncEnvelopeRow {
  resource_type: AllowedSyncResourceType;
  resource_id: string;
  revision: number;
  origin: SyncOrigin;
  idempotency_key: string;
  payload: Record<string, unknown>;
  updated_at: Date;
  deleted_at: Date | null;
}

function rowToEnvelope(row: SyncEnvelopeRow): SyncEnvelope {
  return {
    contract_version: "1.0.0",
    resource_type: row.resource_type,
    resource_id: row.resource_id,
    revision: row.revision,
    updated_at: row.updated_at.toISOString(),
    deleted_at: row.deleted_at ? row.deleted_at.toISOString() : null,
    origin: row.origin,
    idempotency_key: row.idempotency_key,
    payload: row.payload,
  };
}

export class PostgresSyncStore implements SyncStore {
  constructor(private readonly pool: Pool) {}

  private async withTenant<T>(userId: string, fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_user_id', $1, true)", [userId]);
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async getEnvelope(input: {
    userId: string;
    resourceType: AllowedSyncResourceType;
    resourceId: string;
  }): Promise<SyncEnvelope | null> {
    return this.withTenant(input.userId, async (tx) => {
      const res = await tx.query<SyncEnvelopeRow>(
        `SELECT resource_type, resource_id, revision, origin, idempotency_key, payload, updated_at, deleted_at
         FROM public.sync_envelopes
         WHERE user_id = $1 AND resource_type = $2 AND resource_id = $3`,
        [input.userId, input.resourceType, input.resourceId],
      );
      if (res.rowCount === 0) return null;
      return rowToEnvelope(res.rows[0]);
    });
  }

  async putEnvelope(input: PutSyncInput): Promise<SyncMutationResult> {
    const validated = validateAllowlistedPayload({
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      origin: input.origin,
      idempotencyKey: input.idempotencyKey,
      rawDomainInput: input.rawDomainInput,
    });

    const reqHash = computeRequestHash({
      method: "PUT",
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      origin: input.origin,
      ifMatchRevision: input.ifMatchRevision,
      payload: validated.payload,
    });

    return this.withTenant(input.userId, async (tx) => {
      await tx.query(
        `DELETE FROM public.sync_idempotency WHERE user_id = $1 AND expires_at <= NOW()`,
        [input.userId],
      );

      const idemRes = await tx.query<{
        request_hash: Buffer;
        status_code: number;
        response_json: SyncEnvelope;
      }>(
        `SELECT request_hash, status_code, response_json
         FROM public.sync_idempotency
         WHERE user_id = $1 AND idempotency_key = $2 AND expires_at > NOW()
         FOR UPDATE`,
        [input.userId, input.idempotencyKey],
      );

      if ((idemRes.rowCount ?? 0) > 0) {
        const prev = idemRes.rows[0];
        if (!prev.request_hash.equals(reqHash)) {
          throw new SyncError(
            "Idempotency-Key reused with different request parameters.",
            409,
            "IDEMPOTENCY_CONFLICT",
          );
        }
        return {
          statusCode: prev.status_code as 200 | 201,
          envelope: prev.response_json,
          replayed: true,
        };
      }

      const existingRes = await tx.query<SyncEnvelopeRow>(
        `SELECT resource_type, resource_id, revision, origin, idempotency_key, payload, updated_at, deleted_at
         FROM public.sync_envelopes
         WHERE user_id = $1 AND resource_type = $2 AND resource_id = $3
         FOR UPDATE`,
        [input.userId, input.resourceType, input.resourceId],
      );

      let statusCode: 200 | 201;
      let savedRow: SyncEnvelopeRow;

      if ((existingRes.rowCount ?? 0) === 0) {
        if (input.ifMatchRevision !== null && input.ifMatchRevision !== 0) {
          throw new SyncError(
            "Precondition failed: resource does not exist for given If-Match revision.",
            412,
            "PRECONDITION_FAILED",
          );
        }
        const inserted = await tx.query<SyncEnvelopeRow>(
          `INSERT INTO public.sync_envelopes
             (user_id, resource_type, resource_id, revision, origin, idempotency_key, payload, updated_at, deleted_at)
           VALUES ($1, $2, $3, 1, $4, $5, $6::jsonb, NOW(), NULL)
           ON CONFLICT (user_id, resource_type, resource_id) DO NOTHING
           RETURNING resource_type, resource_id, revision, origin, idempotency_key, payload, updated_at, deleted_at`,
          [
            input.userId,
            input.resourceType,
            input.resourceId,
            input.origin,
            input.idempotencyKey,
            JSON.stringify(validated.payload),
          ],
        );
        if ((inserted.rowCount ?? 0) === 0) {
          throw new SyncError(
            "Concurrent creation conflict; fetch latest revision and retry with If-Match.",
            409,
            "CONFLICT",
          );
        }
        statusCode = 201;
        savedRow = inserted.rows[0];
      } else {
        const current = existingRes.rows[0];
        if (input.ifMatchRevision === null) {
          throw new SyncError(
            `Precondition required: provide If-Match="${current.revision}".`,
            428,
            "PRECONDITION_REQUIRED",
          );
        }
        if (input.ifMatchRevision !== current.revision) {
          throw new SyncError(
            `Precondition failed: expected If-Match="${current.revision}".`,
            412,
            "PRECONDITION_FAILED",
          );
        }
        const updated = await tx.query<SyncEnvelopeRow>(
          `UPDATE public.sync_envelopes
           SET revision = revision + 1,
               origin = $4,
               idempotency_key = $5,
               payload = $6::jsonb,
               updated_at = NOW(),
               deleted_at = NULL
           WHERE user_id = $1 AND resource_type = $2 AND resource_id = $3 AND revision = $7
           RETURNING resource_type, resource_id, revision, origin, idempotency_key, payload, updated_at, deleted_at`,
          [
            input.userId,
            input.resourceType,
            input.resourceId,
            input.origin,
            input.idempotencyKey,
            JSON.stringify(validated.payload),
            current.revision,
          ],
        );
        if ((updated.rowCount ?? 0) === 0) {
          throw new SyncError(
            "Concurrent modification conflict; retry with updated If-Match.",
            409,
            "CONFLICT",
          );
        }
        statusCode = 200;
        savedRow = updated.rows[0];
      }

      const envelope = rowToEnvelope(savedRow);
      await tx.query(
        `INSERT INTO public.sync_idempotency
           (user_id, idempotency_key, method, resource_type, resource_id, request_hash, status_code, response_json)
         VALUES ($1, $2, 'PUT', $3, $4, $5, $6, $7::jsonb)`,
        [
          input.userId,
          input.idempotencyKey,
          input.resourceType,
          input.resourceId,
          reqHash,
          statusCode,
          JSON.stringify(envelope),
        ],
      );

      return { statusCode, envelope, replayed: false };
    });
  }

  async deleteEnvelope(input: DeleteSyncInput): Promise<SyncMutationResult> {
    const reqHash = computeRequestHash({
      method: "DELETE",
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      origin: input.origin,
      ifMatchRevision: input.ifMatchRevision,
      payload: null,
    });

    return this.withTenant(input.userId, async (tx) => {
      await tx.query(
        `DELETE FROM public.sync_idempotency WHERE user_id = $1 AND expires_at <= NOW()`,
        [input.userId],
      );

      const idemRes = await tx.query<{
        request_hash: Buffer;
        status_code: number;
        response_json: SyncEnvelope;
      }>(
        `SELECT request_hash, status_code, response_json
         FROM public.sync_idempotency
         WHERE user_id = $1 AND idempotency_key = $2 AND expires_at > NOW()
         FOR UPDATE`,
        [input.userId, input.idempotencyKey],
      );

      if ((idemRes.rowCount ?? 0) > 0) {
        const prev = idemRes.rows[0];
        if (!prev.request_hash.equals(reqHash)) {
          throw new SyncError(
            "Idempotency-Key reused with different request parameters.",
            409,
            "IDEMPOTENCY_CONFLICT",
          );
        }
        return {
          statusCode: prev.status_code as 200 | 201,
          envelope: prev.response_json,
          replayed: true,
        };
      }

      const existingRes = await tx.query<SyncEnvelopeRow>(
        `SELECT resource_type, resource_id, revision, origin, idempotency_key, payload, updated_at, deleted_at
         FROM public.sync_envelopes
         WHERE user_id = $1 AND resource_type = $2 AND resource_id = $3
         FOR UPDATE`,
        [input.userId, input.resourceType, input.resourceId],
      );

      if ((existingRes.rowCount ?? 0) === 0) {
        throw new SyncError("Sync resource not found.", 404, "NOT_FOUND");
      }

      const current = existingRes.rows[0];
      if (input.ifMatchRevision === null) {
        throw new SyncError(
          `Precondition required: provide If-Match="${current.revision}".`,
          428,
          "PRECONDITION_REQUIRED",
        );
      }
      if (input.ifMatchRevision !== current.revision) {
        throw new SyncError(
          `Precondition failed: expected If-Match="${current.revision}".`,
          412,
          "PRECONDITION_FAILED",
        );
      }

      const updated = await tx.query<SyncEnvelopeRow>(
        `UPDATE public.sync_envelopes
         SET revision = revision + 1,
             origin = $4,
             idempotency_key = $5,
             updated_at = NOW(),
             deleted_at = NOW()
         WHERE user_id = $1 AND resource_type = $2 AND resource_id = $3 AND revision = $6
         RETURNING resource_type, resource_id, revision, origin, idempotency_key, payload, updated_at, deleted_at`,
        [
          input.userId,
          input.resourceType,
          input.resourceId,
          input.origin,
          input.idempotencyKey,
          current.revision,
        ],
      );

      if ((updated.rowCount ?? 0) === 0) {
        throw new SyncError(
          "Concurrent modification conflict; retry with updated If-Match.",
          409,
          "CONFLICT",
        );
      }

      const envelope = rowToEnvelope(updated.rows[0]);
      await tx.query(
        `INSERT INTO public.sync_idempotency
           (user_id, idempotency_key, method, resource_type, resource_id, request_hash, status_code, response_json)
         VALUES ($1, $2, 'DELETE', $3, $4, $5, 200, $6::jsonb)`,
        [
          input.userId,
          input.idempotencyKey,
          input.resourceType,
          input.resourceId,
          reqHash,
          JSON.stringify(envelope),
        ],
      );

      return { statusCode: 200, envelope, replayed: false };
    });
  }
}
