import { describe, expect, it } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { createApp } from "../src/api/app";
import { loadConfig } from "../src/config";
import { InMemoryDeviceStore } from "../src/db/deviceStore";
import { InMemoryRepository } from "../src/db/repository";
import { InMemorySyncStore } from "../src/db/syncStore";
import { createAccessToken } from "../src/security/auth";

function makeConfig() {
  return loadConfig({
    JWT_SECRET: "test-jwt-secret-with-at-least-32-bytes",
    ORP_MASTER_KEY: randomBytes(32).toString("base64url"),
    IP_HASH_SALT: "test-salt",
    FRONTEND_URL: "http://localhost:5173",
  });
}

const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";
const INSTALL_READ = "33333333-3333-4333-8333-333333333333";
const INSTALL_WRITE = "44444444-4444-4444-8444-444444444444";

async function humanHeaders(
  config: ReturnType<typeof makeConfig>,
  userId: string,
  role: "member" | "demo" = "member",
) {
  const token = await createAccessToken({
    userId,
    email: `${userId}@example.com`,
    role,
    jwtSecret: config.jwtSecret,
  });
  return { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
}

async function issueDeviceToken(
  deviceStore: InMemoryDeviceStore,
  userId: string,
  installationId: string,
  scopes: string[],
): Promise<string> {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  const { pairingCode } = await deviceStore.createPairingApproval({
    userId,
    installationId,
    codeChallenge: challenge,
    deviceName: "Sync Test Device",
    platform: "darwin",
    scopes,
    ttlSeconds: 300,
    ipHash: "ip_test",
  });
  const issued = await deviceStore.exchangePairingCode({
    pairingCode,
    codeVerifier: verifier,
    installationId,
    deviceName: "Sync Test Device",
    platform: "darwin",
    tokenTtlDays: 90,
    ipHash: "ip_test",
  });
  return issued.deviceToken;
}

describe("Phase 1B.3 S2 — Cloud Sync API (/api/sync/:resource_type/:resource_id)", () => {
  it("enforces authentication, device scopes, If-Match, durable idempotency, allowlist, and tenant isolation", async () => {
    const config = makeConfig();
    const repo = new InMemoryRepository();
    const deviceStore = new InMemoryDeviceStore();
    const syncStore = new InMemorySyncStore();
    const app = createApp({ repo, config, deviceStore, syncStore });

    const headersA = await humanHeaders(config, USER_A, "member");
    const headersB = await humanHeaders(config, USER_B, "member");
    const demoHeaders = await humanHeaders(config, USER_A, "demo");

    const readOnlyDeviceToken = await issueDeviceToken(deviceStore, USER_A, INSTALL_READ, [
      "device:sync:read",
    ]);
    const rwDeviceToken = await issueDeviceToken(deviceStore, USER_A, INSTALL_WRITE, [
      "device:sync:read",
      "device:sync:write",
    ]);

    // 1. Unauthenticated and demo rejected
    const unauth = await app.request("/api/sync/routing_profile/default");
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("cache-control")).toBe("no-store");

    const demoPut = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: { ...demoHeaders, "Idempotency-Key": "idem-demo" },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    });
    expect(demoPut.status).toBe(401);

    // 2. Read-only device cannot PUT or DELETE (403 INSUFFICIENT_SCOPE)
    const roPut = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${readOnlyDeviceToken}`,
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-ro",
      },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    });
    expect(roPut.status).toBe(403);
    expect(((await roPut.json()) as { code: string }).code).toBe("INSUFFICIENT_SCOPE");

    // 3. Rejects forbidden raw secret / arbitrary metadata fields (400 INVALID_SYNC_PAYLOAD)
    const badPayload = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${rwDeviceToken}`,
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-bad-1",
      },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
          api_key: "sk-or-v1-secret",
        },
      }),
    });
    expect(badPayload.status).toBe(400);
    expect(((await badPayload.json()) as { code: string }).code).toBe("INVALID_SYNC_PAYLOAD");

    // 4. Device with write scope creates resource -> 201, ETag: "1"
    const createRes = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${rwDeviceToken}`,
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-create-1",
      },
      body: JSON.stringify({
        origin: "gateway",
        payload: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
          primary_model: "openrouter/auto",
        },
      }),
    });
    expect(createRes.status).toBe(201);
    expect(createRes.headers.get("etag")).toBe('"1"');
    expect(createRes.headers.get("cache-control")).toBe("no-store");
    const createdBody = (await createRes.json()) as { revision: number; origin: string };
    expect(createdBody.revision).toBe(1);
    expect(createdBody.origin).toBe("gateway");

    // 5. Idempotency replay returns identical 201 without bumping revision
    const replayRes = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${rwDeviceToken}`,
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-create-1",
      },
      body: JSON.stringify({
        origin: "gateway",
        payload: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
          primary_model: "openrouter/auto",
        },
      }),
    });
    expect(replayRes.status).toBe(201);
    expect(((await replayRes.json()) as { revision: number }).revision).toBe(1);

    // 6. Conflicting reuse of Idempotency-Key -> 409 IDEMPOTENCY_CONFLICT
    const idemConflict = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${rwDeviceToken}`,
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-create-1",
      },
      body: JSON.stringify({
        origin: "gateway",
        payload: {
          id: "default",
          policy_mode: "free_only",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    });
    expect(idemConflict.status).toBe(409);
    expect(((await idemConflict.json()) as { code: string }).code).toBe("IDEMPOTENCY_CONFLICT");

    // 7. Read-only device can GET User A's resource
    const roGet = await app.request("/api/sync/routing_profile/default", {
      headers: { Authorization: `Bearer ${readOnlyDeviceToken}` },
    });
    expect(roGet.status).toBe(200);
    expect(roGet.headers.get("etag")).toBe('"1"');

    // 8. Cross-tenant isolation: User B cannot read User A's resource
    const crossGet = await app.request("/api/sync/routing_profile/default", {
      headers: headersB,
    });
    expect(crossGet.status).toBe(404);

    // 9. Missing If-Match on existing resource -> 428 PRECONDITION_REQUIRED
    const missingIfMatch = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        ...headersA,
        "Idempotency-Key": "idem-missing-ifmatch",
      },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_only",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    });
    expect(missingIfMatch.status).toBe(428);
    expect(((await missingIfMatch.json()) as { code: string }).code).toBe("PRECONDITION_REQUIRED");

    // 10. Stale If-Match -> 412 PRECONDITION_FAILED
    const stalePut = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        ...headersA,
        "Idempotency-Key": "idem-stale-1",
        "If-Match": '"99"',
      },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_only",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    });
    expect(stalePut.status).toBe(412);
    expect(((await stalePut.json()) as { code: string }).code).toBe("PRECONDITION_FAILED");

    // 11. Oversized body (>32 KiB) -> 413 PAYLOAD_TOO_LARGE
    const oversizedPut = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        ...headersA,
        "Idempotency-Key": "idem-oversize",
        "If-Match": '"1"',
      },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_only",
          paid_fallback_permitted: false,
          strict_budget: true,
          primary_model: "x".repeat(34 * 1024),
        },
      }),
    });
    expect(oversizedPut.status).toBe(413);

    // 12. Valid update with If-Match: "1" -> 200, revision 2
    const updateRes = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        ...headersA,
        "Idempotency-Key": "idem-upd-2",
        "If-Match": '"1"',
      },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_only",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    });
    expect(updateRes.status).toBe(200);
    expect(updateRes.headers.get("etag")).toBe('"2"');

    // 13. Soft delete with If-Match: "2" -> 200, revision 3, deleted_at set
    const delRes = await app.request("/api/sync/routing_profile/default", {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${rwDeviceToken}`,
        "Idempotency-Key": "idem-del-3",
        "If-Match": '"2"',
      },
    });
    expect(delRes.status).toBe(200);
    expect(delRes.headers.get("etag")).toBe('"3"');
    const delBody = (await delRes.json()) as { revision: number; deleted_at: string | null };
    expect(delBody.revision).toBe(3);
    expect(delBody.deleted_at).not.toBeNull();

    // 14. Tombstone resurrection without matching If-Match fails with 412
    const resurrectStale = await app.request("/api/sync/routing_profile/default", {
      method: "PUT",
      headers: {
        ...headersA,
        "Idempotency-Key": "idem-resurrect-stale",
        "If-Match": '"2"',
      },
      body: JSON.stringify({
        payload: {
          id: "default",
          policy_mode: "free_first",
          paid_fallback_permitted: false,
          strict_budget: true,
        },
      }),
    });
    expect(resurrectStale.status).toBe(412);

    // 15. Revoked device credential is rejected with 401
    const devices = await deviceStore.listDevices(USER_A);
    const rwDevice = devices.find((d) => d.installationId === INSTALL_WRITE)!;
    await deviceStore.revokeDevice({
      userId: USER_A,
      deviceId: rwDevice.id,
      eventType: "revoked",
      ipHash: "ip_test",
    });
    const revokedGet = await app.request("/api/sync/routing_profile/default", {
      headers: { Authorization: `Bearer ${rwDeviceToken}` },
    });
    expect(revokedGet.status).toBe(401);

    // 16. Expired device credential is rejected with 401
    const expiredToken = await issueDeviceToken(deviceStore, USER_A, "55555555-5555-4555-8555-555555555555", [
      "device:sync:read",
    ]);
    // Issue with negative TTL via direct store call to simulate expired token
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
    const { pairingCode } = await deviceStore.createPairingApproval({
      userId: USER_A,
      installationId: "66666666-6666-4666-8666-666666666666",
      codeChallenge: challenge,
      deviceName: "Expired Device",
      platform: "linux",
      scopes: ["device:sync:read"],
      ttlSeconds: 300,
      ipHash: "ip_test",
    });
    const issuedExpired = await deviceStore.exchangePairingCode({
      pairingCode,
      codeVerifier: verifier,
      installationId: "66666666-6666-4666-8666-666666666666",
      deviceName: "Expired Device",
      platform: "linux",
      tokenTtlDays: -1,
      ipHash: "ip_test",
    });
    expect(expiredToken.length).toBeGreaterThan(10);
    const expiredGet = await app.request("/api/sync/routing_profile/default", {
      headers: { Authorization: `Bearer ${issuedExpired.deviceToken}` },
    });
    expect(expiredGet.status).toBe(401);
  });
});
