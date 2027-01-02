import { Hono } from "hono";
import { z } from "zod";
import type { AllowedSyncResourceType } from "../contracts/syncAllowlist";
import type { AuthenticatedDevicePrincipal } from "../db/deviceStore";
import { SyncError, type SyncOrigin, type SyncStore } from "../db/syncStore";
import type { AuthenticatedActor } from "../security/auth";

const MAX_SYNC_BODY_BYTES = 32 * 1024;
const ALLOWED_RESOURCE_TYPES = new Set<AllowedSyncResourceType>([
  "routing_profile",
  "project",
  "usage_snapshot",
]);

const RESOURCE_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;

const PutSyncBodySchema = z
  .object({
    origin: z.enum(["gateway", "cloud", "desktop"]).optional(),
    payload: z.record(z.unknown()),
  })
  .strict();

function errorBody(error: string, code: string, retryable = false) {
  return {
    contract_version: "1.0.0" as const,
    error,
    code,
    request_id: null,
    retryable,
  };
}

function parseIfMatch(rawHeader: string | undefined): number | null {
  if (rawHeader === undefined) return null;
  const trimmed = rawHeader.trim();
  if (!trimmed) {
    throw new SyncError("If-Match header cannot be empty.", 400, "INVALID_IF_MATCH");
  }
  const normalized = trimmed.replace(/^W\//i, "").replace(/^"(.*)"$/, "$1");
  if (!/^[0-9]+$/.test(normalized)) {
    throw new SyncError("If-Match header must be a revision integer.", 400, "INVALID_IF_MATCH");
  }
  const parsed = Number.parseInt(normalized, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new SyncError("If-Match revision out of range.", 400, "INVALID_IF_MATCH");
  }
  return parsed;
}

function resolveSyncCaller(
  actor: AuthenticatedActor,
  device: AuthenticatedDevicePrincipal | null | undefined,
  requiredScope: "device:sync:read" | "device:sync:write",
): { userId: string; defaultOrigin: SyncOrigin } {
  if (device) {
    if (!device.scopes.includes(requiredScope)) {
      throw new SyncError(
        `Device credential lacks required scope: ${requiredScope}.`,
        403,
        "INSUFFICIENT_SCOPE",
      );
    }
    return { userId: device.userId, defaultOrigin: "gateway" };
  }
  if (actor.isAuthenticated && actor.userId && actor.role !== "demo") {
    return { userId: actor.userId, defaultOrigin: "cloud" };
  }
  throw new SyncError(
    "Authenticated human session or scoped device credential required.",
    401,
    "UNAUTHORIZED",
  );
}

function parseResourceParams(rawType: string, rawId: string): {
  resourceType: AllowedSyncResourceType;
  resourceId: string;
} {
  if (!ALLOWED_RESOURCE_TYPES.has(rawType as AllowedSyncResourceType)) {
    throw new SyncError(`Unsupported sync resource_type: ${rawType}`, 400, "INVALID_RESOURCE_TYPE");
  }
  if (!RESOURCE_ID_PATTERN.test(rawId)) {
    throw new SyncError("Invalid sync resource_id format.", 400, "INVALID_RESOURCE_ID");
  }
  return {
    resourceType: rawType as AllowedSyncResourceType,
    resourceId: rawId,
  };
}

export function registerSyncRoutes(
  app: Hono<{
    Variables: {
      actor: AuthenticatedActor;
      devicePrincipal?: AuthenticatedDevicePrincipal | null;
    };
  }>,
  deps: {
    syncStore: SyncStore;
  },
) {
  app.get("/api/sync/:resource_type/:resource_id", async (c) => {
    try {
      const caller = resolveSyncCaller(
        c.get("actor"),
        c.get("devicePrincipal"),
        "device:sync:read",
      );
      const { resourceType, resourceId } = parseResourceParams(
        c.req.param("resource_type"),
        c.req.param("resource_id"),
      );
      const envelope = await deps.syncStore.getEnvelope({
        userId: caller.userId,
        resourceType,
        resourceId,
      });
      if (!envelope) {
        return c.json(errorBody("Sync resource not found.", "NOT_FOUND"), 404);
      }
      c.header("ETag", `"${envelope.revision}"`);
      return c.json(envelope, 200);
    } catch (err) {
      if (err instanceof SyncError) {
        return c.json(
          errorBody(err.message, err.code, err.retryable),
          err.statusCode as 400 | 401 | 403 | 404 | 409 | 412 | 413 | 428,
        );
      }
      throw err;
    }
  });

  app.put("/api/sync/:resource_type/:resource_id", async (c) => {
    try {
      const caller = resolveSyncCaller(
        c.get("actor"),
        c.get("devicePrincipal"),
        "device:sync:write",
      );
      const { resourceType, resourceId } = parseResourceParams(
        c.req.param("resource_type"),
        c.req.param("resource_id"),
      );

      const idempotencyKey = c.req.header("idempotency-key")?.trim() ?? "";
      if (!idempotencyKey || idempotencyKey.length > 128) {
        throw new SyncError(
          "Idempotency-Key header is required (1-128 chars).",
          400,
          "MISSING_IDEMPOTENCY_KEY",
        );
      }

      const ifMatchRevision = parseIfMatch(c.req.header("if-match"));
      const rawText = await c.req.text();
      if (Buffer.byteLength(rawText, "utf8") > MAX_SYNC_BODY_BYTES) {
        throw new SyncError("Sync request payload exceeds 32 KiB limit.", 413, "PAYLOAD_TOO_LARGE");
      }
      let jsonBody: unknown = null;
      try {
        jsonBody = JSON.parse(rawText);
      } catch {
        jsonBody = null;
      }
      const parsedBody = PutSyncBodySchema.safeParse(jsonBody);
      if (!parsedBody.success) {
        throw new SyncError("Invalid sync PUT body.", 400, "INVALID_REQUEST");
      }

      const result = await deps.syncStore.putEnvelope({
        userId: caller.userId,
        resourceType,
        resourceId,
        origin: parsedBody.data.origin ?? caller.defaultOrigin,
        idempotencyKey,
        ifMatchRevision,
        rawDomainInput: parsedBody.data.payload,
      });

      c.header("ETag", `"${result.envelope.revision}"`);
      return c.json(result.envelope, result.statusCode);
    } catch (err) {
      if (err instanceof SyncError) {
        return c.json(
          errorBody(err.message, err.code, err.retryable),
          err.statusCode as 400 | 401 | 403 | 404 | 409 | 412 | 413 | 428,
        );
      }
      throw err;
    }
  });

  app.delete("/api/sync/:resource_type/:resource_id", async (c) => {
    try {
      const caller = resolveSyncCaller(
        c.get("actor"),
        c.get("devicePrincipal"),
        "device:sync:write",
      );
      const { resourceType, resourceId } = parseResourceParams(
        c.req.param("resource_type"),
        c.req.param("resource_id"),
      );

      const idempotencyKey = c.req.header("idempotency-key")?.trim() ?? "";
      if (!idempotencyKey || idempotencyKey.length > 128) {
        throw new SyncError(
          "Idempotency-Key header is required (1-128 chars).",
          400,
          "MISSING_IDEMPOTENCY_KEY",
        );
      }

      const ifMatchRevision = parseIfMatch(c.req.header("if-match"));
      const result = await deps.syncStore.deleteEnvelope({
        userId: caller.userId,
        resourceType,
        resourceId,
        origin: caller.defaultOrigin,
        idempotencyKey,
        ifMatchRevision,
      });

      c.header("ETag", `"${result.envelope.revision}"`);
      return c.json(result.envelope, result.statusCode);
    } catch (err) {
      if (err instanceof SyncError) {
        return c.json(
          errorBody(err.message, err.code, err.retryable),
          err.statusCode as 400 | 401 | 403 | 404 | 409 | 412 | 413 | 428,
        );
      }
      throw err;
    }
  });
}
