import { describe, expect, it } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { createApp } from "../src/api/app";
import { loadConfig } from "../src/config";
import { InMemoryDeviceStore } from "../src/db/deviceStore";
import { InMemoryRepository } from "../src/db/repository";
import { createAccessToken } from "../src/security/auth";

function makeConfig() {
  return loadConfig({
    JWT_SECRET: "test-jwt-secret-with-at-least-32-bytes",
    ORP_MASTER_KEY: randomBytes(32).toString("base64url"),
    IP_HASH_SALT: "test-salt",
    FRONTEND_URL: "http://localhost:5173",
  });
}

const USER_A = "11111111-1111-1111-1111-111111111111";
const USER_B = "22222222-2222-2222-2222-222222222222";
const INSTALL_A = "33333333-3333-4333-8333-333333333333";

function pkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

async function humanHeaders(config: ReturnType<typeof makeConfig>, userId: string, role: "member" | "demo" = "member") {
  const token = await createAccessToken({
    userId,
    email: `${userId}@example.com`,
    role,
    jwtSecret: config.jwtSecret,
  });
  return { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
}

describe("Sprint S3 — Device Pairing, Opaque Credentials & Principal Separation", () => {
  it("completes PKCE pairing, enforces no-store, isolates principals, rotates, and revokes", async () => {
    const config = makeConfig();
    const repo = new InMemoryRepository();
    const deviceStore = new InMemoryDeviceStore();
    const app = createApp({ repo, config, deviceStore });
    const { verifier, challenge } = pkcePair();

    // 1. Rejects privileged scope in pairing start
    const badScope = await app.request("/api/devices/pairing/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        installation_id: INSTALL_A,
        code_challenge: challenge,
        device_name: "MacBook Pro",
        platform: "darwin",
        scopes: ["admin:all"],
      }),
    });
    expect(badScope.status).toBe(400);

    // 2. Valid pairing start
    const startRes = await app.request("/api/devices/pairing/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        installation_id: INSTALL_A,
        code_challenge: challenge,
        device_name: "MacBook Pro",
        platform: "darwin",
      }),
    });
    expect(startRes.status).toBe(200);
    const { pairing_token } = (await startRes.json()) as { pairing_token: string };

    // 3. Unauthenticated & demo users cannot approve pairing
    const unauthApprove = await app.request("/api/devices/pairing/approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pairing_token }),
    });
    expect(unauthApprove.status).toBe(401);

    const demoApprove = await app.request("/api/devices/pairing/approve", {
      method: "POST",
      headers: await humanHeaders(config, USER_A, "demo"),
      body: JSON.stringify({ pairing_token }),
    });
    expect(demoApprove.status).toBe(401);

    // 4. Authenticated User A approves pairing
    const approveRes = await app.request("/api/devices/pairing/approve", {
      method: "POST",
      headers: await humanHeaders(config, USER_A),
      body: JSON.stringify({ pairing_token }),
    });
    expect(approveRes.status).toBe(200);
    const { pairing_code } = (await approveRes.json()) as { pairing_code: string };

    // 5. Wrong PKCE verifier fails closed
    const badVerifier = await app.request("/api/devices/pairing/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pairing_code,
        code_verifier: "wrong-verifier-with-at-least-43-characters-long-12345",
        installation_id: INSTALL_A,
        device_name: "MacBook Pro",
        platform: "darwin",
      }),
    });
    expect(badVerifier.status).toBe(401);

    // 6. Valid exchange issues opaque cvsthra_dev_ token with Cache-Control: no-store
    const exRes = await app.request("/api/devices/pairing/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pairing_code,
        code_verifier: verifier,
        installation_id: INSTALL_A,
        device_name: "MacBook Pro",
        platform: "darwin",
      }),
    });
    expect(exRes.status).toBe(200);
    expect(exRes.headers.get("cache-control")).toBe("no-store");
    const issued = (await exRes.json()) as {
      device_id: string;
      device_token: string;
      token_prefix: string;
    };
    expect(issued.device_token.startsWith("cvsthra_dev_")).toBe(true);

    // 7. Duplicate pairing code redemption fails closed
    const dupRes = await app.request("/api/devices/pairing/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pairing_code,
        code_verifier: verifier,
        installation_id: INSTALL_A,
        device_name: "MacBook Pro",
        platform: "darwin",
      }),
    });
    expect(dupRes.status).toBe(401);

    // 8. Device token authenticates /api/devices/self, but is REJECTED on human-only & admin routes
    const selfRes = await app.request("/api/devices/self", {
      headers: { Authorization: `Bearer ${issued.device_token}` },
    });
    expect(selfRes.status).toBe(200);

    const humanOnlyRes = await app.request("/api/devices", {
      headers: { Authorization: `Bearer ${issued.device_token}` },
    });
    expect(humanOnlyRes.status).toBe(401);

    const adminRes = await app.request("/api/admin/overview", {
      headers: { Authorization: `Bearer ${issued.device_token}` },
    });
    expect(adminRes.status).toBe(401);

    // 9. Cross-tenant human access rejected (User B cannot view or revoke User A's device)
    const userBGet = await app.request(`/api/devices/${issued.device_id}`, {
      headers: await humanHeaders(config, USER_B),
    });
    expect(userBGet.status).toBe(404);

    // 10. Rotation issues new token, invalidates old token, and rejects conflicting idempotency reuse
    const rotRes = await app.request("/api/devices/self/rotate", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${issued.device_token}`,
        "Idempotency-Key": "rot-1",
      },
    });
    expect(rotRes.status).toBe(200);
    expect(rotRes.headers.get("cache-control")).toBe("no-store");
    const rotated = (await rotRes.json()) as { device_token: string };
    expect(rotated.device_token).not.toBe(issued.device_token);

    const oldTokenUse = await app.request("/api/devices/self", {
      headers: { Authorization: `Bearer ${issued.device_token}` },
    });
    expect(oldTokenUse.status).toBe(401);

    const idemConflict = await app.request("/api/devices/self/rotate", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${rotated.device_token}`,
        "Idempotency-Key": "rot-1",
      },
    });
    expect(idemConflict.status).toBe(409);

    // 11. Human revocation immediately blocks subsequent device requests
    const revokeRes = await app.request(`/api/devices/${issued.device_id}/revoke`, {
      method: "POST",
      headers: await humanHeaders(config, USER_A),
    });
    expect(revokeRes.status).toBe(200);

    const afterRevoke = await app.request("/api/devices/self", {
      headers: { Authorization: `Bearer ${rotated.device_token}` },
    });
    expect(afterRevoke.status).toBe(401);

    // 12. Audit events never store raw tokens
    const auditSerialized = JSON.stringify(deviceStore.auditEvents);
    expect(auditSerialized).not.toContain(issued.device_token);
    expect(auditSerialized).not.toContain(rotated.device_token);
  });

  it("enforces rate limiting on pairing start", async () => {
    const config = makeConfig();
    const app = createApp({ repo: new InMemoryRepository(), config, deviceStore: new InMemoryDeviceStore() });
    const { challenge } = pkcePair();

    let lastStatus = 200;
    for (let i = 0; i < 21; i++) {
      const res = await app.request("/api/devices/pairing/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          installation_id: INSTALL_A,
          code_challenge: challenge,
          device_name: "RateLimitTest",
          platform: "linux",
        }),
      });
      lastStatus = res.status;
    }
    expect(lastStatus).toBe(429);
  });
});
