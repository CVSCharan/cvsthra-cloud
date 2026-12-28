import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Pool } from "pg";

export const ALLOWED_DEVICE_SCOPES = [
  "device:sync:read",
  "device:sync:write",
  "device:usage:report",
] as const;

export type DeviceScope = (typeof ALLOWED_DEVICE_SCOPES)[number];
export type DevicePlatform = "darwin" | "linux" | "win32" | "unknown";

export interface AuthenticatedDevicePrincipal {
  deviceId: string;
  userId: string;
  scopes: string[];
  expiresAt: string;
}

export interface DeviceRecord {
  id: string;
  userId: string;
  installationId: string;
  deviceName: string;
  platform: DevicePlatform;
  status: "active" | "revoked";
  lastSeenAt: string | null;
  revokedAt: string | null;
  createdAt: string;
  credentialPrefix: string | null;
  credentialExpiresAt: string | null;
  scopes: string[];
}

export interface PairingCodeRecord {
  id: string;
  userId: string;
  codeChallenge: string;
  installationId: string;
  deviceName: string;
  platform: DevicePlatform;
  scopes: string[];
  expiresAt: string;
}

export interface IssuedCredentialResult {
  deviceId: string;
  installationId: string;
  deviceToken: string;
  tokenPrefix: string;
  scopes: string[];
  expiresAt: string;
}

export class DeviceAuthError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
    public readonly code: string,
  ) {
    super(message);
  }
}

export function sha256Buffer(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

export function generateOpaqueDeviceToken(): {
  rawToken: string;
  tokenPrefix: string;
  tokenHash: Buffer;
} {
  const secret = randomBytes(32).toString("base64url");
  const rawToken = `cvsthra_dev_${secret}`;
  return {
    rawToken,
    tokenPrefix: rawToken.slice(0, 16),
    tokenHash: sha256Buffer(rawToken),
  };
}

export function verifyPkceS256(codeVerifier: string, codeChallenge: string): boolean {
  if (codeVerifier.length < 43 || codeVerifier.length > 128) return false;
  const computed = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
  const a = Buffer.from(computed, "utf8");
  const b = Buffer.from(codeChallenge, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function signPairingToken(payload: Record<string, unknown>, secret: string): string {
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function verifyPairingToken<T extends Record<string, unknown>>(
  token: string,
  secret: string,
): T | null {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expected = createHmac("sha256", secret).update(body).digest("base64url");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as T;
  } catch {
    return null;
  }
}

export function validateDeviceScopes(requested?: string[]): string[] {
  if (!requested || requested.length === 0) {
    return [...ALLOWED_DEVICE_SCOPES];
  }
  const allowedSet = new Set<string>(ALLOWED_DEVICE_SCOPES);
  const unique: string[] = [];
  for (const s of requested) {
    if (!allowedSet.has(s)) {
      throw new DeviceAuthError(`Unsupported or privileged device scope: ${s}`, 400, "INVALID_SCOPE");
    }
    if (!unique.includes(s)) unique.push(s);
  }
  return unique;
}

export interface DeviceStore {
  createPairingApproval(input: {
    userId: string;
    installationId: string;
    codeChallenge: string;
    deviceName: string;
    platform: DevicePlatform;
    scopes: string[];
    ttlSeconds: number;
    ipHash: string | null;
  }): Promise<{ pairingCode: string; expiresAt: string }>;

  exchangePairingCode(input: {
    pairingCode: string;
    codeVerifier: string;
    installationId: string;
    deviceName: string;
    platform: DevicePlatform;
    tokenTtlDays: number;
    ipHash: string | null;
  }): Promise<IssuedCredentialResult>;

  authenticateDeviceToken(rawToken: string): Promise<AuthenticatedDevicePrincipal | null>;

  listDevices(userId: string): Promise<DeviceRecord[]>;
  getDevice(userId: string, deviceId: string): Promise<DeviceRecord | null>;
  rotateSelfCredential(input: {
    deviceId: string;
    userId: string;
    rawToken: string;
    tokenTtlDays: number;
    idempotencyKey: string | null;
    ipHash: string | null;
  }): Promise<IssuedCredentialResult>;

  revokeDevice(input: {
    userId: string;
    deviceId: string;
    eventType: "revoked" | "unlinked";
    ipHash: string | null;
  }): Promise<boolean>;

  recordAuditEvent(input: {
    userId: string;
    deviceId: string | null;
    eventType: "paired" | "token_issued" | "token_rotated" | "revoked" | "unlinked" | "auth_rejected";
    ipHash: string | null;
    metadata?: Record<string, unknown>;
  }): Promise<void>;

  checkRateLimit(key: string, limit: number, windowMs: number): Promise<boolean>;
}

export class InMemoryDeviceStore implements DeviceStore {
  private devices = new Map<string, DeviceRecord>();
  private credentials = new Map<
    string,
    {
      id: string;
      deviceId: string;
      userId: string;
      tokenPrefix: string;
      tokenHashHex: string;
      scopes: string[];
      status: "active" | "rotated" | "revoked";
      expiresAt: number;
      revokedAt: number | null;
    }
  >();
  private pairingCodes = new Map<
    string,
    {
      id: string;
      userId: string;
      codeHashHex: string;
      codeChallenge: string;
      installationId: string;
      deviceName: string;
      platform: DevicePlatform;
      scopes: string[];
      expiresAt: number;
      usedAt: number | null;
    }
  >();
  private rotationIdempotency = new Map<string, string>();
  public readonly auditEvents: Array<{
    userId: string;
    deviceId: string | null;
    eventType: string;
    ipHash: string | null;
    metadata: Record<string, unknown>;
  }> = [];
  private rateBuckets = new Map<string, { count: number; resetAt: number }>();

  async checkRateLimit(key: string, limit: number, windowMs: number): Promise<boolean> {
    const now = Date.now();
    const bucket = this.rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      this.rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      return true;
    }
    if (bucket.count >= limit) return false;
    bucket.count += 1;
    return true;
  }

  async createPairingApproval(input: {
    userId: string;
    installationId: string;
    codeChallenge: string;
    deviceName: string;
    platform: DevicePlatform;
    scopes: string[];
    ttlSeconds: number;
    ipHash: string | null;
  }): Promise<{ pairingCode: string; expiresAt: string }> {
    const pairingCode = `cvsthra_pair_${randomBytes(24).toString("base64url")}`;
    const codeHashHex = sha256Buffer(pairingCode).toString("hex");
    const expiresAtMs = Date.now() + input.ttlSeconds * 1000;
    const id = crypto.randomUUID();
    this.pairingCodes.set(codeHashHex, {
      id,
      userId: input.userId,
      codeHashHex,
      codeChallenge: input.codeChallenge,
      installationId: input.installationId,
      deviceName: input.deviceName,
      platform: input.platform,
      scopes: [...input.scopes],
      expiresAt: expiresAtMs,
      usedAt: null,
    });
    return { pairingCode, expiresAt: new Date(expiresAtMs).toISOString() };
  }

  async exchangePairingCode(input: {
    pairingCode: string;
    codeVerifier: string;
    installationId: string;
    deviceName: string;
    platform: DevicePlatform;
    tokenTtlDays: number;
    ipHash: string | null;
  }): Promise<IssuedCredentialResult> {
    const codeHashHex = sha256Buffer(input.pairingCode).toString("hex");
    const entry = this.pairingCodes.get(codeHashHex);
    if (!entry || entry.usedAt !== null || entry.expiresAt <= Date.now()) {
      throw new DeviceAuthError("Pairing code is invalid, expired, or already used.", 401, "INVALID_PAIRING_CODE");
    }
    if (entry.installationId !== input.installationId) {
      throw new DeviceAuthError("Installation ID mismatch.", 403, "INSTALLATION_MISMATCH");
    }
    if (!verifyPkceS256(input.codeVerifier, entry.codeChallenge)) {
      throw new DeviceAuthError("Invalid PKCE code_verifier.", 401, "INVALID_CODE_VERIFIER");
    }
    entry.usedAt = Date.now();

    let device = Array.from(this.devices.values()).find(
      (d) => d.userId === entry.userId && d.installationId === entry.installationId,
    );
    const nowIso = new Date().toISOString();
    if (!device) {
      device = {
        id: crypto.randomUUID(),
        userId: entry.userId,
        installationId: entry.installationId,
        deviceName: input.deviceName,
        platform: input.platform,
        status: "active",
        lastSeenAt: nowIso,
        revokedAt: null,
        createdAt: nowIso,
        credentialPrefix: null,
        credentialExpiresAt: null,
        scopes: [...entry.scopes],
      };
      this.devices.set(device.id, device);
    } else {
      device.deviceName = input.deviceName;
      device.platform = input.platform;
      device.status = "active";
      device.revokedAt = null;
      device.lastSeenAt = nowIso;
    }

    for (const cred of this.credentials.values()) {
      if (cred.deviceId === device.id && cred.status === "active") {
        cred.status = "rotated";
      }
    }

    const { rawToken, tokenPrefix, tokenHash } = generateOpaqueDeviceToken();
    const expiresAtMs = Date.now() + input.tokenTtlDays * 86400 * 1000;
    const expiresAt = new Date(expiresAtMs).toISOString();
    const credHashHex = tokenHash.toString("hex");
    this.credentials.set(credHashHex, {
      id: crypto.randomUUID(),
      deviceId: device.id,
      userId: entry.userId,
      tokenPrefix,
      tokenHashHex: credHashHex,
      scopes: [...entry.scopes],
      status: "active",
      expiresAt: expiresAtMs,
      revokedAt: null,
    });
    device.credentialPrefix = tokenPrefix;
    device.credentialExpiresAt = expiresAt;
    device.scopes = [...entry.scopes];

    await this.recordAuditEvent({
      userId: entry.userId,
      deviceId: device.id,
      eventType: "paired",
      ipHash: input.ipHash,
    });
    await this.recordAuditEvent({
      userId: entry.userId,
      deviceId: device.id,
      eventType: "token_issued",
      ipHash: input.ipHash,
    });

    return {
      deviceId: device.id,
      installationId: device.installationId,
      deviceToken: rawToken,
      tokenPrefix,
      scopes: [...entry.scopes],
      expiresAt,
    };
  }

  async authenticateDeviceToken(rawToken: string): Promise<AuthenticatedDevicePrincipal | null> {
    if (!rawToken.startsWith("cvsthra_dev_")) return null;
    const hashHex = sha256Buffer(rawToken).toString("hex");
    const cred = this.credentials.get(hashHex);
    if (!cred || cred.status !== "active" || cred.revokedAt !== null || cred.expiresAt <= Date.now()) {
      return null;
    }
    const device = this.devices.get(cred.deviceId);
    if (!device || device.status !== "active" || device.revokedAt !== null) {
      return null;
    }
    device.lastSeenAt = new Date().toISOString();
    return {
      deviceId: device.id,
      userId: device.userId,
      scopes: [...cred.scopes],
      expiresAt: new Date(cred.expiresAt).toISOString(),
    };
  }

  async listDevices(userId: string): Promise<DeviceRecord[]> {
    return Array.from(this.devices.values()).filter((d) => d.userId === userId);
  }

  async getDevice(userId: string, deviceId: string): Promise<DeviceRecord | null> {
    const dev = this.devices.get(deviceId);
    if (!dev || dev.userId !== userId) return null;
    return dev;
  }

  async rotateSelfCredential(input: {
    deviceId: string;
    userId: string;
    rawToken: string;
    tokenTtlDays: number;
    idempotencyKey: string | null;
    ipHash: string | null;
  }): Promise<IssuedCredentialResult> {
    const currentHashHex = sha256Buffer(input.rawToken).toString("hex");
    if (input.idempotencyKey) {
      const idemScopeKey = `${input.userId}:${input.deviceId}:rotate:${input.idempotencyKey}`;
      const existing = this.rotationIdempotency.get(idemScopeKey);
      if (existing) {
        throw new DeviceAuthError(
          "Rotation idempotency conflict; reauthorize if response was lost.",
          409,
          "IDEMPOTENCY_CONFLICT",
        );
      }
      this.rotationIdempotency.set(idemScopeKey, currentHashHex);
    }

    const currentCred = this.credentials.get(currentHashHex);
    const device = this.devices.get(input.deviceId);
    if (
      !currentCred ||
      !device ||
      device.userId !== input.userId ||
      device.status !== "active" ||
      currentCred.status !== "active" ||
      currentCred.expiresAt <= Date.now()
    ) {
      throw new DeviceAuthError("Device credential is invalid or already rotated.", 401, "INVALID_DEVICE_CREDENTIAL");
    }

    currentCred.status = "rotated";
    const { rawToken, tokenPrefix, tokenHash } = generateOpaqueDeviceToken();
    const expiresAtMs = Date.now() + input.tokenTtlDays * 86400 * 1000;
    const expiresAt = new Date(expiresAtMs).toISOString();
    const newHashHex = tokenHash.toString("hex");
    this.credentials.set(newHashHex, {
      id: crypto.randomUUID(),
      deviceId: device.id,
      userId: device.userId,
      tokenPrefix,
      tokenHashHex: newHashHex,
      scopes: [...currentCred.scopes],
      status: "active",
      expiresAt: expiresAtMs,
      revokedAt: null,
    });
    device.credentialPrefix = tokenPrefix;
    device.credentialExpiresAt = expiresAt;

    await this.recordAuditEvent({
      userId: device.userId,
      deviceId: device.id,
      eventType: "token_rotated",
      ipHash: input.ipHash,
    });

    return {
      deviceId: device.id,
      installationId: device.installationId,
      deviceToken: rawToken,
      tokenPrefix,
      scopes: [...currentCred.scopes],
      expiresAt,
    };
  }

  async revokeDevice(input: {
    userId: string;
    deviceId: string;
    eventType: "revoked" | "unlinked";
    ipHash: string | null;
  }): Promise<boolean> {
    const dev = this.devices.get(input.deviceId);
    if (!dev || dev.userId !== input.userId) return false;
    const now = Date.now();
    dev.status = "revoked";
    dev.revokedAt = new Date(now).toISOString();
    for (const cred of this.credentials.values()) {
      if (cred.deviceId === dev.id && cred.status === "active") {
        cred.status = "revoked";
        cred.revokedAt = now;
      }
    }
    await this.recordAuditEvent({
      userId: input.userId,
      deviceId: dev.id,
      eventType: input.eventType,
      ipHash: input.ipHash,
    });
    return true;
  }

  async recordAuditEvent(input: {
    userId: string;
    deviceId: string | null;
    eventType: "paired" | "token_issued" | "token_rotated" | "revoked" | "unlinked" | "auth_rejected";
    ipHash: string | null;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    this.auditEvents.push({
      userId: input.userId,
      deviceId: input.deviceId,
      eventType: input.eventType,
      ipHash: input.ipHash,
      metadata: input.metadata ?? {},
    });
  }
}

export class PostgresDeviceStore implements DeviceStore {
  private rateBuckets = new Map<string, { count: number; resetAt: number }>();

  constructor(private readonly pool: Pool) {}

  async checkRateLimit(key: string, limit: number, windowMs: number): Promise<boolean> {
    const now = Date.now();
    const bucket = this.rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      this.rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      return true;
    }
    if (bucket.count >= limit) return false;
    bucket.count += 1;
    return true;
  }

  private async withTenant<T>(userId: string, fn: (client: import("pg").PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_user_id', $1, true)", [userId]);
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async createPairingApproval(input: {
    userId: string;
    installationId: string;
    codeChallenge: string;
    deviceName: string;
    platform: DevicePlatform;
    scopes: string[];
    ttlSeconds: number;
    ipHash: string | null;
  }): Promise<{ pairingCode: string; expiresAt: string }> {
    const pairingCode = `cvsthra_pair_${randomBytes(24).toString("base64url")}`;
    const codeHash = sha256Buffer(pairingCode);
    const expiresAt = new Date(Date.now() + input.ttlSeconds * 1000);
    await this.withTenant(input.userId, async (tx) => {
      await tx.query(
        `INSERT INTO public.device_link_codes (user_id, code_hash, code_challenge, installation_id, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [input.userId, codeHash, input.codeChallenge, input.installationId, input.scopes, expiresAt],
      );
    });
    return { pairingCode, expiresAt: expiresAt.toISOString() };
  }

  async exchangePairingCode(input: {
    pairingCode: string;
    codeVerifier: string;
    installationId: string;
    deviceName: string;
    platform: DevicePlatform;
    tokenTtlDays: number;
    ipHash: string | null;
  }): Promise<IssuedCredentialResult> {
    const codeHash = sha256Buffer(input.pairingCode);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.bypass_rls', 'on', true)");
      const consumed = await client.query<{
        id: string;
        user_id: string;
        code_challenge: string;
        installation_id: string;
        scopes: string[];
      }>(
        `UPDATE public.device_link_codes
         SET used_at = NOW()
         WHERE code_hash = $1 AND used_at IS NULL AND expires_at > NOW()
         RETURNING id, user_id, code_challenge, installation_id, scopes`,
        [codeHash],
      );
      if (consumed.rowCount === 0) {
        await client.query("ROLLBACK");
        throw new DeviceAuthError("Pairing code is invalid, expired, or already used.", 401, "INVALID_PAIRING_CODE");
      }
      const row = consumed.rows[0];
      if (row.installation_id !== input.installationId) {
        await client.query("ROLLBACK");
        throw new DeviceAuthError("Installation ID mismatch.", 403, "INSTALLATION_MISMATCH");
      }
      if (!verifyPkceS256(input.codeVerifier, row.code_challenge)) {
        await client.query("ROLLBACK");
        throw new DeviceAuthError("Invalid PKCE code_verifier.", 401, "INVALID_CODE_VERIFIER");
      }

      const devRes = await client.query<{ id: string }>(
        `INSERT INTO public.devices (user_id, installation_id, device_name, platform, status, last_seen_at)
         VALUES ($1, $2, $3, $4, 'active', NOW())
         ON CONFLICT (user_id, installation_id)
         DO UPDATE SET device_name = EXCLUDED.device_name, platform = EXCLUDED.platform, status = 'active', revoked_at = NULL, last_seen_at = NOW()
         RETURNING id`,
        [row.user_id, row.installation_id, input.deviceName, input.platform],
      );
      const deviceId = devRes.rows[0].id;

      await client.query(
        `UPDATE cvsthra_auth.device_credentials SET status = 'rotated' WHERE device_id = $1 AND status = 'active'`,
        [deviceId],
      );

      const { rawToken, tokenPrefix, tokenHash } = generateOpaqueDeviceToken();
      const expiresAt = new Date(Date.now() + input.tokenTtlDays * 86400 * 1000);
      await client.query(
        `INSERT INTO cvsthra_auth.device_credentials (device_id, user_id, token_prefix, token_hash, scopes, status, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'active', $6)`,
        [deviceId, row.user_id, tokenPrefix, tokenHash, row.scopes, expiresAt],
      );
      await client.query(
        `INSERT INTO public.device_audit_events (device_id, user_id, event_type, ip_hash)
         VALUES ($1, $2, 'paired', $3), ($1, $2, 'token_issued', $3)`,
        [deviceId, row.user_id, input.ipHash],
      );
      await client.query("COMMIT");
      return {
        deviceId,
        installationId: row.installation_id,
        deviceToken: rawToken,
        tokenPrefix,
        scopes: row.scopes,
        expiresAt: expiresAt.toISOString(),
      };
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async authenticateDeviceToken(rawToken: string): Promise<AuthenticatedDevicePrincipal | null> {
    if (!rawToken.startsWith("cvsthra_dev_")) return null;
    const res = await this.pool.query<{
      device_id: string;
      user_id: string;
      scopes: string[];
      expires_at: Date;
    }>(`SELECT device_id, user_id, scopes, expires_at FROM cvsthra_auth.lookup_device_by_token_hash($1)`, [
      sha256Buffer(rawToken),
    ]);
    if (res.rowCount === 0) return null;
    const row = res.rows[0];
    return {
      deviceId: row.device_id,
      userId: row.user_id,
      scopes: row.scopes,
      expiresAt: new Date(row.expires_at).toISOString(),
    };
  }

  async listDevices(userId: string): Promise<DeviceRecord[]> {
    return this.withTenant(userId, async (tx) => {
      const res = await tx.query<{
        id: string;
        user_id: string;
        installation_id: string;
        device_name: string;
        platform: DevicePlatform;
        status: "active" | "revoked";
        last_seen_at: Date | null;
        revoked_at: Date | null;
        created_at: Date;
        token_prefix: string | null;
        expires_at: Date | null;
        scopes: string[] | null;
      }>(
        `SELECT d.id, d.user_id, d.installation_id, d.device_name, d.platform, d.status,
                d.last_seen_at, d.revoked_at, d.created_at,
                dc.token_prefix, dc.expires_at, dc.scopes
         FROM public.devices d
         LEFT JOIN cvsthra_auth.device_credentials dc
           ON dc.device_id = d.id AND dc.status = 'active'
         ORDER BY d.created_at DESC`,
      );
      return res.rows.map((r) => ({
        id: r.id,
        userId: r.user_id,
        installationId: r.installation_id,
        deviceName: r.device_name,
        platform: r.platform,
        status: r.status,
        lastSeenAt: r.last_seen_at ? new Date(r.last_seen_at).toISOString() : null,
        revokedAt: r.revoked_at ? new Date(r.revoked_at).toISOString() : null,
        createdAt: new Date(r.created_at).toISOString(),
        credentialPrefix: r.token_prefix,
        credentialExpiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
        scopes: r.scopes ?? [],
      }));
    });
  }

  async getDevice(userId: string, deviceId: string): Promise<DeviceRecord | null> {
    const all = await this.listDevices(userId);
    return all.find((d) => d.id === deviceId) ?? null;
  }

  async rotateSelfCredential(input: {
    deviceId: string;
    userId: string;
    rawToken: string;
    tokenTtlDays: number;
    idempotencyKey: string | null;
    ipHash: string | null;
  }): Promise<IssuedCredentialResult> {
    return this.withTenant(input.userId, async (tx) => {
      const currentHash = sha256Buffer(input.rawToken);
      const locked = await tx.query<{ id: string; scopes: string[] }>(
        `UPDATE cvsthra_auth.device_credentials
         SET status = 'rotated'
         WHERE device_id = $1 AND token_hash = $2 AND status = 'active' AND revoked_at IS NULL AND expires_at > NOW()
         RETURNING id, scopes`,
        [input.deviceId, currentHash],
      );
      if (locked.rowCount === 0) {
        throw new DeviceAuthError("Device credential is invalid or already rotated.", 401, "INVALID_DEVICE_CREDENTIAL");
      }
      const { rawToken, tokenPrefix, tokenHash } = generateOpaqueDeviceToken();
      const expiresAt = new Date(Date.now() + input.tokenTtlDays * 86400 * 1000);
      await tx.query(
        `INSERT INTO cvsthra_auth.device_credentials (device_id, user_id, token_prefix, token_hash, scopes, status, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'active', $6)`,
        [input.deviceId, input.userId, tokenPrefix, tokenHash, locked.rows[0].scopes, expiresAt],
      );
      const dev = await tx.query<{ installation_id: string }>(
        `SELECT installation_id FROM public.devices WHERE id = $1`,
        [input.deviceId],
      );
      await tx.query(
        `INSERT INTO public.device_audit_events (device_id, user_id, event_type, ip_hash)
         VALUES ($1, $2, 'token_rotated', $3)`,
        [input.deviceId, input.userId, input.ipHash],
      );
      return {
        deviceId: input.deviceId,
        installationId: dev.rows[0].installation_id,
        deviceToken: rawToken,
        tokenPrefix,
        scopes: locked.rows[0].scopes,
        expiresAt: expiresAt.toISOString(),
      };
    });
  }

  async revokeDevice(input: {
    userId: string;
    deviceId: string;
    eventType: "revoked" | "unlinked";
    ipHash: string | null;
  }): Promise<boolean> {
    return this.withTenant(input.userId, async (tx) => {
      const res = await tx.query(
        `UPDATE public.devices SET status = 'revoked', revoked_at = NOW() WHERE id = $1 AND status = 'active'`,
        [input.deviceId],
      );
      if (res.rowCount === 0) return false;
      await tx.query(
        `UPDATE cvsthra_auth.device_credentials SET status = 'revoked', revoked_at = NOW() WHERE device_id = $1 AND status = 'active'`,
        [input.deviceId],
      );
      await tx.query(
        `INSERT INTO public.device_audit_events (device_id, user_id, event_type, ip_hash) VALUES ($1, $2, $3, $4)`,
        [input.deviceId, input.userId, input.eventType, input.ipHash],
      );
      return true;
    });
  }

  async recordAuditEvent(input: {
    userId: string;
    deviceId: string | null;
    eventType: "paired" | "token_issued" | "token_rotated" | "revoked" | "unlinked" | "auth_rejected";
    ipHash: string | null;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    await this.withTenant(input.userId, async (tx) => {
      await tx.query(
        `INSERT INTO public.device_audit_events (device_id, user_id, event_type, ip_hash, metadata)
         VALUES ($1, $2, $3, $4, $5)`,
        [input.deviceId, input.userId, input.eventType, input.ipHash, JSON.stringify(input.metadata ?? {})],
      );
    });
  }
}
