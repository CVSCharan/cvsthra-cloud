import { Hono } from "hono";
import { z } from "zod";
import type { AuthenticatedActor } from "../security/auth";
import {
  type AuthenticatedDevicePrincipal,
  DeviceAuthError,
  type DeviceStore,
  signPairingToken,
  validateDeviceScopes,
  verifyPairingToken,
} from "../db/deviceStore";

const StartPairingSchema = z.object({
  installation_id: z.string().uuid(),
  code_challenge: z.string().min(43).max(128),
  device_name: z.string().min(1).max(120),
  platform: z.enum(["darwin", "linux", "win32", "unknown"]).default("unknown"),
  scopes: z.array(z.string().min(1)).max(10).optional(),
});

const ApprovePairingSchema = z.object({
  pairing_token: z.string().min(10),
});

const ExchangePairingSchema = z.object({
  pairing_code: z.string().min(10),
  code_verifier: z.string().min(43).max(128),
  installation_id: z.string().uuid(),
  device_name: z.string().min(1).max(120),
  platform: z.enum(["darwin", "linux", "win32", "unknown"]).default("unknown"),
});

function errorBody(error: string, code: string, retryable = false) {
  return {
    contract_version: "1.0.0" as const,
    error,
    code,
    request_id: null,
    retryable,
  };
}

export function registerDeviceRoutes(
  app: Hono<{
    Variables: {
      actor: AuthenticatedActor;
      devicePrincipal?: AuthenticatedDevicePrincipal | null;
    };
  }>,
  deps: {
    deviceStore: DeviceStore;
    pairingSecret: string;
    tokenTtlDays?: number;
  },
) {
  const ttlDays = deps.tokenTtlDays ?? 90;

  // 1. Restricted unauthenticated pairing initiation (HMAC-signed token; zero DB write before consent)
  app.post("/api/devices/pairing/start", async (c) => {
    const actor = c.get("actor");
    const allowed = await deps.deviceStore.checkRateLimit(`pair_start:${actor.ipHash}`, 20, 60_000);
    if (!allowed) {
      return c.json(errorBody("Too many pairing requests.", "RATE_LIMITED", true), 429);
    }
    const parsed = StartPairingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(errorBody("Invalid pairing start payload.", "INVALID_REQUEST"), 400);
    }
    try {
      const scopes = validateDeviceScopes(parsed.data.scopes);
      const exp = Date.now() + 10 * 60_000;
      const pairingToken = signPairingToken(
        {
          installation_id: parsed.data.installation_id,
          code_challenge: parsed.data.code_challenge,
          device_name: parsed.data.device_name,
          platform: parsed.data.platform,
          scopes,
          exp,
        },
        deps.pairingSecret,
      );
      return c.json(
        {
          pairing_token: pairingToken,
          scopes,
          expires_at: new Date(exp).toISOString(),
        },
        200,
      );
    } catch (err) {
      if (err instanceof DeviceAuthError) {
        return c.json(errorBody(err.message, err.code), err.statusCode as 400);
      }
      throw err;
    }
  });

  // 2. Explicit authenticated human user consent (rejects device tokens & demo role)
  app.post("/api/devices/pairing/approve", async (c) => {
    const actor = c.get("actor");
    if (!actor.isAuthenticated || !actor.userId || actor.role === "demo") {
      return c.json(errorBody("Authenticated human user session required.", "UNAUTHORIZED"), 401);
    }
    const allowed = await deps.deviceStore.checkRateLimit(`pair_approve:${actor.userId}`, 20, 60_000);
    if (!allowed) {
      return c.json(errorBody("Too many pairing approvals.", "RATE_LIMITED", true), 429);
    }
    const parsed = ApprovePairingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(errorBody("Invalid approval payload.", "INVALID_REQUEST"), 400);
    }
    const claims = verifyPairingToken<{
      installation_id: string;
      code_challenge: string;
      device_name: string;
      platform: "darwin" | "linux" | "win32" | "unknown";
      scopes: string[];
      exp: number;
    }>(parsed.data.pairing_token, deps.pairingSecret);
    if (!claims || claims.exp <= Date.now()) {
      return c.json(errorBody("Pairing token is invalid or expired.", "INVALID_PAIRING_TOKEN"), 401);
    }
    const approved = await deps.deviceStore.createPairingApproval({
      userId: actor.userId,
      installationId: claims.installation_id,
      codeChallenge: claims.code_challenge,
      deviceName: claims.device_name,
      platform: claims.platform,
      scopes: claims.scopes,
      ttlSeconds: 300,
      ipHash: actor.ipHash,
    });
    return c.json(
      {
        approved: true,
        pairing_code: approved.pairingCode,
        device_name: claims.device_name,
        platform: claims.platform,
        scopes: claims.scopes,
        expires_at: approved.expiresAt,
      },
      200,
    );
  });

  // 3. Atomic single-use pairing code + PKCE verifier exchange
  app.post("/api/devices/pairing/exchange", async (c) => {
    const actor = c.get("actor");
    const allowed = await deps.deviceStore.checkRateLimit(`pair_exchange:${actor.ipHash}`, 20, 60_000);
    if (!allowed) {
      return c.json(errorBody("Too many exchange attempts.", "RATE_LIMITED", true), 429);
    }
    const parsed = ExchangePairingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(errorBody("Invalid exchange payload.", "INVALID_REQUEST"), 400);
    }
    try {
      const issued = await deps.deviceStore.exchangePairingCode({
        pairingCode: parsed.data.pairing_code,
        codeVerifier: parsed.data.code_verifier,
        installationId: parsed.data.installation_id,
        deviceName: parsed.data.device_name,
        platform: parsed.data.platform,
        tokenTtlDays: ttlDays,
        ipHash: actor.ipHash,
      });
      return c.json(
        {
          device_id: issued.deviceId,
          installation_id: issued.installationId,
          device_token: issued.deviceToken,
          token_prefix: issued.tokenPrefix,
          scopes: issued.scopes,
          expires_at: issued.expiresAt,
        },
        200,
      );
    } catch (err) {
      if (err instanceof DeviceAuthError) {
        return c.json(errorBody(err.message, err.code), err.statusCode as 401 | 403);
      }
      throw err;
    }
  });

  // 4. Human user device listing & inspection
  app.get("/api/devices", async (c) => {
    const actor = c.get("actor");
    if (!actor.isAuthenticated || !actor.userId || actor.role === "demo") {
      return c.json(errorBody("Authenticated human user session required.", "UNAUTHORIZED"), 401);
    }
    const devices = await deps.deviceStore.listDevices(actor.userId);
    return c.json({ devices }, 200);
  });

  // 5. Device self-status (device credential ONLY)
  app.get("/api/devices/self", async (c) => {
    const device = c.get("devicePrincipal");
    if (!device) {
      return c.json(errorBody("Valid device credential required.", "INVALID_DEVICE_CREDENTIAL"), 401);
    }
    const record = await deps.deviceStore.getDevice(device.userId, device.deviceId);
    if (!record || record.status !== "active") {
      return c.json(errorBody("Device is revoked or missing.", "DEVICE_REVOKED"), 401);
    }
    return c.json(
      {
        device_id: record.id,
        installation_id: record.installationId,
        device_name: record.deviceName,
        platform: record.platform,
        status: record.status,
        scopes: device.scopes,
        expires_at: device.expiresAt,
      },
      200,
    );
  });

  // 6. Device self-rotation (device credential ONLY)
  app.post("/api/devices/self/rotate", async (c) => {
    const device = c.get("devicePrincipal");
    const actor = c.get("actor");
    if (!device) {
      return c.json(errorBody("Valid device credential required.", "INVALID_DEVICE_CREDENTIAL"), 401);
    }
    const allowed = await deps.deviceStore.checkRateLimit(`rotate:${device.deviceId}`, 10, 60_000);
    if (!allowed) {
      return c.json(errorBody("Too many rotation requests.", "RATE_LIMITED", true), 429);
    }
    const authHeader = c.req.header("authorization") ?? "";
    const rawToken = authHeader.replace(/^Bearer\s+/i, "").trim();
    const idempotencyKey = c.req.header("idempotency-key")?.trim() || null;
    try {
      const issued = await deps.deviceStore.rotateSelfCredential({
        deviceId: device.deviceId,
        userId: device.userId,
        rawToken,
        tokenTtlDays: ttlDays,
        idempotencyKey,
        ipHash: actor.ipHash,
      });
      return c.json(
        {
          device_id: issued.deviceId,
          installation_id: issued.installationId,
          device_token: issued.deviceToken,
          token_prefix: issued.tokenPrefix,
          scopes: issued.scopes,
          expires_at: issued.expiresAt,
        },
        200,
      );
    } catch (err) {
      if (err instanceof DeviceAuthError) {
        return c.json(errorBody(err.message, err.code), err.statusCode as 401 | 409);
      }
      throw err;
    }
  });

  // 7. Device self-unlink (device credential ONLY)
  app.post("/api/devices/self/unlink", async (c) => {
    const device = c.get("devicePrincipal");
    const actor = c.get("actor");
    if (!device) {
      return c.json(errorBody("Valid device credential required.", "INVALID_DEVICE_CREDENTIAL"), 401);
    }
    const revoked = await deps.deviceStore.revokeDevice({
      userId: device.userId,
      deviceId: device.deviceId,
      eventType: "unlinked",
      ipHash: actor.ipHash,
    });
    if (!revoked) {
      return c.json(errorBody("Device already unlinked or missing.", "DEVICE_NOT_FOUND"), 404);
    }
    return c.json({ unlinked: true, device_id: device.deviceId }, 200);
  });

  // 8. Human user device detail & revocation
  app.get("/api/devices/:id", async (c) => {
    const actor = c.get("actor");
    if (!actor.isAuthenticated || !actor.userId || actor.role === "demo") {
      return c.json(errorBody("Authenticated human user session required.", "UNAUTHORIZED"), 401);
    }
    const dev = await deps.deviceStore.getDevice(actor.userId, c.req.param("id"));
    if (!dev) {
      return c.json(errorBody("Device not found.", "DEVICE_NOT_FOUND"), 404);
    }
    return c.json({ device: dev }, 200);
  });

  app.post("/api/devices/:id/revoke", async (c) => {
    const actor = c.get("actor");
    if (!actor.isAuthenticated || !actor.userId || actor.role === "demo") {
      return c.json(errorBody("Authenticated human user session required.", "UNAUTHORIZED"), 401);
    }
    const revoked = await deps.deviceStore.revokeDevice({
      userId: actor.userId,
      deviceId: c.req.param("id"),
      eventType: "revoked",
      ipHash: actor.ipHash,
    });
    if (!revoked) {
      return c.json(errorBody("Device not found or already revoked.", "DEVICE_NOT_FOUND"), 404);
    }
    return c.json({ revoked: true, device_id: c.req.param("id") }, 200);
  });
}
