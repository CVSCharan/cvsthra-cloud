import { APP_VERSION } from "../version";

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function buildOpenApiSpec(serverUrl: string) {
  return {
    openapi: "3.1.0",
    info: {
      title: "CVSTHRA Cloud Control Plane API",
      version: APP_VERSION,
      description:
        "Multi-tenant BYOK OpenRouter FinOps gateway, outbound secret firewall, and isolated Cloud Runner control plane.",
      license: {
        name: "MIT",
        url: "https://github.com/CVSCharan/orp-cloud/blob/main/LICENSE",
      },
    },
    servers: [{ url: serverUrl, description: "CVSTHRA Cloud API" }],
    components: {
      securitySchemes: {
        BearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "JWT",
          description: "HS256 JWT issued by /api/auth/github/callback, /api/auth/google/callback, or /api/auth/demo-login.",
        },
        DeviceBearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "cvsthra_dev_<opaque>",
          description: "Scoped 256-bit opaque device credential issued by /api/devices/pairing/exchange.",
        },
        SessionCookie: {
          type: "apiKey",
          in: "cookie",
          name: "cvsthra_session",
          description: "HttpOnly session cookie (with legacy orp_session fallback); browser writes require X-Requested-With.",
        },
      },
      schemas: {
        ErrorEnvelope: {
          type: "object",
          additionalProperties: false,
          required: ["contract_version", "error", "code"],
          properties: {
            contract_version: { type: "string", const: "1.0.0" },
            error: { type: "string", minLength: 1 },
            code: { type: "string", minLength: 1, maxLength: 64 },
            request_id: { type: ["string", "null"] },
            retryable: { type: "boolean" },
          },
        },
      },
    },
    paths: {
      "/": {
        get: {
          operationId: "getApiLanding",
          summary: "Branded API landing HTML",
          tags: ["System"],
          "x-visibility": "infrastructure",
          "x-tenant-scope": "global",
          responses: { "200": { description: "HTML landing page" } },
        },
      },
      "/openapi.json": {
        get: {
          operationId: "getOpenApiSpec",
          summary: "OpenAPI 3.1 specification JSON",
          tags: ["System"],
          "x-visibility": "infrastructure",
          "x-tenant-scope": "global",
          responses: { "200": { description: "OpenAPI 3.1 JSON document" } },
        },
      },
      "/docs": {
        get: {
          operationId: "getScalarDocs",
          summary: "Interactive Scalar API reference HTML",
          tags: ["System"],
          "x-visibility": "infrastructure",
          "x-tenant-scope": "global",
          responses: { "200": { description: "Scalar HTML page" } },
        },
      },
      "/health": {
        get: {
          operationId: "getHealth",
          summary: "Service & database health",
          tags: ["System"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "global",
          responses: {
            "200": { description: "Health status with live Neon Postgres ping" },
          },
        },
      },
      "/api/auth/github": {
        get: {
          operationId: "startGithubOAuth",
          summary: "Initiate GitHub OAuth login",
          tags: ["Auth"],
          "x-visibility": "auth_flow",
          "x-tenant-scope": "global",
          responses: { "302": { description: "Redirect to GitHub OAuth" } },
        },
      },
      "/api/auth/github/callback": {
        get: {
          operationId: "completeGithubOAuth",
          summary: "Complete GitHub OAuth callback",
          tags: ["Auth"],
          "x-visibility": "auth_flow",
          "x-tenant-scope": "global",
          responses: { "302": { description: "Redirect with session cookie or CLI callback" } },
        },
      },
      "/api/auth/google": {
        get: {
          operationId: "startGoogleOidc",
          summary: "Initiate Google OIDC login or identity link",
          tags: ["Auth"],
          "x-visibility": "auth_flow",
          "x-tenant-scope": "global",
          responses: { "302": { description: "Redirect to Google OIDC" } },
        },
      },
      "/api/auth/google/callback": {
        get: {
          operationId: "completeGoogleOidc",
          summary: "Complete Google OIDC callback",
          tags: ["Auth"],
          "x-visibility": "auth_flow",
          "x-tenant-scope": "global",
          responses: { "302": { description: "Redirect after OIDC verification" }, "409": { description: "Identity collision" } },
        },
      },
      "/api/auth/dev-login": {
        post: {
          operationId: "devLogin",
          summary: "Development-only login (disabled in production)",
          tags: ["Auth"],
          "x-visibility": "dev_only",
          "x-tenant-scope": "global",
          responses: { "200": { description: "Dev JWT" }, "404": { description: "Disabled when ENABLE_DEV_LOGIN is false" } },
        },
      },
      "/api/auth/demo-login": {
        post: {
          operationId: "demoLogin",
          summary: "Issue short-lived view-only Demo User JWT",
          tags: ["Auth"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "global",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    device_id: { type: "string", minLength: 8 },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Returns 1h role=demo JWT" },
            "403": { description: "Turnstile verification failed" },
          },
        },
      },
      "/api/auth/me": {
        get: {
          operationId: "getAuthMe",
          summary: "Inspect current authenticated actor",
          tags: ["Auth"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Actor identity, role, and BYOK status" } },
        },
      },
      "/api/auth/providers": {
        get: {
          operationId: "getAuthProviders",
          summary: "List enabled OAuth/login providers",
          tags: ["Auth"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "global",
          responses: { "200": { description: "Provider flags" } },
        },
      },
      "/api/auth/logout": {
        post: {
          operationId: "logout",
          summary: "Revoke current Bearer JWT in Postgres and clear session cookies",
          tags: ["Auth"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Token revoked" } },
        },
      },
      "/api/identities": {
        get: {
          operationId: "listIdentities",
          summary: "List linked OAuth/OIDC identities for current user",
          tags: ["Auth"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Linked identities" } },
        },
      },
      "/api/identities/{provider}": {
        delete: {
          operationId: "unlinkIdentity",
          summary: "Unlink a linked identity (blocks removing last identity)",
          tags: ["Auth"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "provider", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Identity unlinked" }, "400": { description: "Cannot unlink last identity" } },
        },
      },
      "/api/demo/quota": {
        get: {
          operationId: "getDemoQuota",
          summary: "Get IP demo quota and global daily pool status",
          tags: ["Demo"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "ip_device",
          responses: { "200": { description: "Current demo quota counts and pool spend" } },
        },
      },
      "/api/keys": {
        put: {
          operationId: "upsertByokKey",
          summary: "Encrypt & store OpenRouter BYOK key (AES-256-GCM)",
          tags: ["BYOK Vault"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: {
            "200": { description: "Key encrypted and saved" },
            "403": { description: "Blocked for role=demo" },
          },
        },
        delete: {
          operationId: "deleteByokKey",
          summary: "Delete stored BYOK key",
          tags: ["BYOK Vault"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Key removed" } },
        },
      },
      "/api/spend": {
        get: {
          operationId: "getSpend",
          summary: "Get monthly FinOps spend, cap, and recent requests",
          tags: ["FinOps"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Monthly spend summary" } },
        },
      },
      "/v1/chat/completions": {
        post: {
          operationId: "createChatCompletion",
          summary: "OpenAI-compatible OpenRouter proxy with outbound secret redaction and SSE support",
          tags: ["Gateway"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: {
            "200": { description: "Completion JSON or text/event-stream SSE" },
            "402": { description: "Missing BYOK key or monthly cap reached" },
            "429": { description: "Demo IP/Device quota or rate limit exceeded" },
          },
        },
      },
      "/api/jobs": {
        get: {
          operationId: "listJobs",
          summary: "List tenant Cloud Runner jobs",
          tags: ["Cloud Runner"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "List of jobs" } },
        },
        post: {
          operationId: "createJob",
          summary: "Queue a new Cloud Runner job",
          tags: ["Cloud Runner"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: {
            "201": { description: "Job queued" },
            "403": { description: "Blocked for role=demo" },
          },
        },
      },
      "/api/jobs/{id}": {
        get: {
          operationId: "getJob",
          summary: "Get single Cloud Runner job status",
          tags: ["Cloud Runner"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Job details" }, "404": { description: "Not found" } },
        },
      },
      "/api/jobs/{id}/approve": {
        post: {
          operationId: "approveJob",
          summary: "Approve a job awaiting review",
          tags: ["Cloud Runner"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Job approved" } },
        },
      },
      "/api/jobs/{id}/stream": {
        get: {
          operationId: "streamJob",
          summary: "Stream live SSE job status updates",
          tags: ["Cloud Runner"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "text/event-stream" } },
        },
      },
      "/mcp": {
        post: {
          operationId: "handleMcpRpc",
          summary: "Remote Streamable MCP JSON-RPC 2.0 endpoint",
          tags: ["MCP"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: {
            "200": { description: "JSON-RPC 2.0 MCP response" },
            "401": { description: "Authentication required" },
          },
        },
      },
      "/api/devices/pairing/start": {
        post: {
          operationId: "startDevicePairing",
          summary: "Initiate device pairing with PKCE S256 challenge",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "global",
          responses: { "200": { description: "Signed pairing_token" }, "429": { description: "Rate limited" } },
        },
      },
      "/api/devices/pairing/approve": {
        post: {
          operationId: "approveDevicePairing",
          summary: "Explicit human-user consent to link a device",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Single-use pairing_code" }, "401": { description: "Human auth required" } },
        },
      },
      "/api/devices/pairing/exchange": {
        post: {
          operationId: "exchangeDevicePairing",
          summary: "Exchange pairing_code and PKCE code_verifier for opaque device credential",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          responses: { "200": { description: "Issued device_token (no-store)" }, "401": { description: "Invalid code or verifier" } },
        },
      },
      "/api/devices": {
        get: {
          operationId: "listDevices",
          summary: "List devices owned by the authenticated human user",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Device metadata list" } },
        },
      },
      "/api/devices/self": {
        get: {
          operationId: "getDeviceSelf",
          summary: "Inspect current authenticated device status and scopes",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ DeviceBearerAuth: [] }],
          responses: { "200": { description: "Device status" }, "401": { description: "Invalid or revoked device credential" } },
        },
      },
      "/api/devices/self/rotate": {
        post: {
          operationId: "rotateDeviceSelfCredential",
          summary: "Atomically rotate the authenticated device's opaque credential",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ DeviceBearerAuth: [] }],
          responses: { "200": { description: "New device_token (no-store)" }, "409": { description: "Idempotency conflict" } },
        },
      },
      "/api/devices/self/unlink": {
        post: {
          operationId: "unlinkDeviceSelf",
          summary: "Unlink and revoke the authenticated device",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ DeviceBearerAuth: [] }],
          responses: { "200": { description: "Device unlinked" } },
        },
      },
      "/api/devices/{id}": {
        get: {
          operationId: "getDeviceById",
          summary: "Get device metadata by ID (human user session)",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Device metadata" }, "404": { description: "Not found" } },
        },
      },
      "/api/devices/{id}/revoke": {
        post: {
          operationId: "revokeDeviceById",
          summary: "Revoke a linked device and its active credentials",
          tags: ["Devices"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Device revoked" }, "404": { description: "Not found" } },
        },
      },
      "/api/projects": {
        get: {
          operationId: "listProjects",
          summary: "List accessible projects",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Project list" } },
        },
        post: {
          operationId: "createProject",
          summary: "Create a project",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "201": { description: "Project created" } },
        },
      },
      "/api/projects/{id}": {
        patch: {
          operationId: "updateProject",
          summary: "Update a project",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Project updated" } },
        },
        delete: {
          operationId: "deleteProject",
          summary: "Delete a project",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Project deleted" } },
        },
      },
      "/api/projects/{id}/members": {
        get: {
          operationId: "listProjectMembers",
          summary: "List project members",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Members list" } },
        },
        post: {
          operationId: "addProjectMember",
          summary: "Add member to project (owner only)",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "201": { description: "Member added" } },
        },
      },
      "/api/projects/{id}/members/{userId}": {
        patch: {
          operationId: "updateProjectMemberRole",
          summary: "Update project member role (owner only)",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [
            { name: "id", in: "path", required: true, schema: { type: "string" } },
            { name: "userId", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: { "200": { description: "Role updated" } },
        },
        delete: {
          operationId: "removeProjectMember",
          summary: "Remove project member (owner only)",
          tags: ["Projects"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [
            { name: "id", in: "path", required: true, schema: { type: "string" } },
            { name: "userId", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: { "200": { description: "Member removed" } },
        },
      },
      "/api/conversations": {
        get: {
          operationId: "listConversations",
          summary: "List conversations (paginated)",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Conversation list" } },
        },
        post: {
          operationId: "createConversation",
          summary: "Create conversation",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "201": { description: "Conversation created" } },
        },
      },
      "/api/conversations/search": {
        get: {
          operationId: "searchConversations",
          summary: "Search conversations and messages",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Search matches" } },
        },
      },
      "/api/conversations/{id}": {
        get: {
          operationId: "getConversation",
          summary: "Get conversation metadata",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Conversation" } },
        },
        patch: {
          operationId: "updateConversation",
          summary: "Update conversation metadata/archive state",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Updated conversation" } },
        },
        delete: {
          operationId: "deleteConversation",
          summary: "Delete conversation",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Deleted" } },
        },
      },
      "/api/conversations/{id}/messages": {
        get: {
          operationId: "listMessages",
          summary: "List messages in conversation (cursor-paginated)",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Messages page" } },
        },
        post: {
          operationId: "postMessage",
          summary: "Send user turn and stream assistant reply (SSE)",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "text/event-stream assistant reply" } },
        },
      },
      "/api/conversations/{id}/messages/retry": {
        post: {
          operationId: "retryLastMessage",
          summary: "Retry last user turn without duplication (SSE)",
          tags: ["Conversations"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user_or_project",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "text/event-stream assistant reply" } },
        },
      },
      "/api/sync/{resource_type}/{resource_id}": {
        get: {
          operationId: "getSyncEnvelope",
          summary: "Fetch allowlisted sync envelope by resource type and id",
          tags: ["Sync"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }, { DeviceBearerAuth: [] }],
          parameters: [
            { name: "resource_type", in: "path", required: true, schema: { type: "string" } },
            { name: "resource_id", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: {
            "200": { description: "SyncEnvelope JSON with ETag revision header" },
            "401": { description: "Unauthorized" },
            "403": { description: "Insufficient device scope" },
            "404": { description: "Sync resource not found" },
          },
        },
        put: {
          operationId: "putSyncEnvelope",
          summary: "Upsert allowlisted sync envelope with atomic If-Match and Idempotency-Key",
          tags: ["Sync"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }, { DeviceBearerAuth: [] }],
          parameters: [
            { name: "resource_type", in: "path", required: true, schema: { type: "string" } },
            { name: "resource_id", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: {
            "200": { description: "SyncEnvelope updated" },
            "201": { description: "SyncEnvelope created" },
            "400": { description: "Invalid sync payload or missing Idempotency-Key" },
            "401": { description: "Unauthorized" },
            "403": { description: "Insufficient device scope" },
            "409": { description: "Idempotency conflict or concurrent creation race" },
            "412": { description: "Precondition failed (stale If-Match revision)" },
            "413": { description: "Sync payload exceeds 32 KiB limit" },
            "428": { description: "Precondition required (missing If-Match on update)" },
          },
        },
        delete: {
          operationId: "deleteSyncEnvelope",
          summary: "Soft-delete allowlisted sync envelope with atomic If-Match and Idempotency-Key",
          tags: ["Sync"],
          "x-visibility": "public_contract",
          "x-tenant-scope": "user",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }, { DeviceBearerAuth: [] }],
          parameters: [
            { name: "resource_type", in: "path", required: true, schema: { type: "string" } },
            { name: "resource_id", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: {
            "200": { description: "SyncEnvelope tombstoned" },
            "400": { description: "Missing Idempotency-Key or invalid If-Match" },
            "401": { description: "Unauthorized" },
            "403": { description: "Insufficient device scope" },
            "404": { description: "Sync resource not found" },
            "409": { description: "Idempotency conflict" },
            "412": { description: "Precondition failed (stale If-Match revision)" },
            "428": { description: "Precondition required (missing If-Match on delete)" },
          },
        },
      },
      "/api/admin/overview": {
        get: {
          operationId: "adminGetOverview",
          summary: "Internal admin overview",
          tags: ["Admin"],
          "x-visibility": "internal_admin",
          "x-tenant-scope": "global",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          responses: { "200": { description: "Admin overview" }, "403": { description: "Admin role required" } },
        },
      },
      "/api/admin/quotas/{ipHash}/reset": {
        post: {
          operationId: "adminResetIpQuota",
          summary: "Internal admin demo IP quota reset",
          tags: ["Admin"],
          "x-visibility": "internal_admin",
          "x-tenant-scope": "global",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "ipHash", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Quota reset" }, "403": { description: "Admin role required" } },
        },
      },
      "/api/admin/users/{userId}": {
        patch: {
          operationId: "adminUpdateUserRole",
          summary: "Internal admin user role update",
          tags: ["Admin"],
          "x-visibility": "internal_admin",
          "x-tenant-scope": "global",
          security: [{ BearerAuth: [] }, { SessionCookie: [] }],
          parameters: [{ name: "userId", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "User role updated" }, "403": { description: "Admin role required" } },
        },
      },
    },
  };
}

export function renderApiLandingHtml(opts: { dbOk: boolean; consoleUrl: string }): string {
  const safeConsoleUrl = escapeHtml(opts.consoleUrl);
  const statusLabel = opts.dbOk ? "Operational · Neon Postgres Connected" : "Degraded · DB Unreachable";
  const dotColor = opts.dbOk ? "#10b981" : "#f59e0b";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CVSTHRA Cloud API · Control Plane</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: radial-gradient(ellipse at top, rgba(16,185,129,0.12), transparent 55%), #09090b;
      color: #f4f4f5;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 720px;
      background: rgba(24, 24, 27, 0.72);
      border: 1px solid #27272a;
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 24px 60px -20px rgba(0,0,0,0.7);
    }
    .top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 16px; }
    .pill {
      display: inline-flex; align-items: center; gap: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11px; padding: 4px 10px; border-radius: 999px;
      border: 1px solid rgba(16,185,129,0.3); background: rgba(16,185,129,0.1); color: #6ee7b7;
    }
    .dot { width: 7px; height: 7px; border-radius: 999px; background: ${dotColor}; }
    h1 { margin: 20px 0 8px; font-size: 24px; letter-spacing: -0.02em; }
    p { margin: 0; font-size: 14px; line-height: 1.6; color: #a1a1aa; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 20px; }
    a.btn {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 9px 14px; border-radius: 8px; font-size: 12px; font-weight: 500;
      text-decoration: none; transition: 150ms ease;
    }
    a.primary { background: #059669; color: #fff; }
    a.primary:hover { background: #10b981; }
    a.secondary { background: #18181b; color: #e4e4e7; border: 1px solid #27272a; }
    a.secondary:hover { border-color: #3f3f46; }
    .routes {
      margin-top: 22px; border: 1px solid #27272a; border-radius: 12px;
      background: #09090b; overflow: hidden;
    }
    .route {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 10px 14px; border-bottom: 1px solid #18181b;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
    }
    .route:last-child { border-bottom: none; }
    .method { color: #34d399; font-weight: 600; min-width: 48px; display: inline-block; }
    .desc { color: #71717a; font-family: ui-sans-serif, sans-serif; font-size: 12px; }
  </style>
</head>
<body>
  <main class="card">
    <div class="top">
      <div class="brand">
        <svg width="28" height="28" viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <rect width="32" height="32" rx="8" fill="#18181b"/>
          <rect x="0.75" y="0.75" width="30.5" height="30.5" rx="7.25" stroke="#27272a" stroke-width="1.5"/>
          <path d="M7 10.5H13.5L17.5 16L13.5 21.5H7" stroke="#e4e4e7" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M17.5 16H25" stroke="#10b981" stroke-width="2.2" stroke-linecap="round"/>
          <circle cx="24" cy="16" r="2.5" fill="#10b981"/>
        </svg>
        CVSTHRA Cloud API <span style="color:#71717a;font-weight:400;font-size:12px;">v${APP_VERSION}</span>
      </div>
      <span class="pill"><span class="dot"></span>${escapeHtml(statusLabel)}</span>
    </div>

    <h1>Multi-Tenant BYOK &amp; Cloud Runner Control Plane</h1>
    <p>This host serves the CVSTHRA Cloud HTTP API, AES-256-GCM key vault, and SSE sandbox endpoints. Use the interactive reference below or open the Web Console.</p>

    <div class="actions">
      <a class="btn primary" href="/docs">Open API Docs (Scalar)</a>
      <a class="btn secondary" href="/openapi.json">OpenAPI 3.1 JSON</a>
      <a class="btn secondary" href="${safeConsoleUrl}" target="_blank" rel="noreferrer">Open Web Console</a>
    </div>

    <div class="routes">
      <div class="route"><span><span class="method">GET</span>/health</span><span class="desc">Service &amp; Postgres status</span></div>
      <div class="route"><span><span class="method">POST</span>/api/auth/demo-login</span><span class="desc">View-only demo JWT (1/1 IP+Device)</span></div>
      <div class="route"><span><span class="method">POST</span>/v1/chat/completions</span><span class="desc">OpenAI-compatible OpenRouter proxy</span></div>
      <div class="route"><span><span class="method">GET</span>/api/jobs</span><span class="desc">Tenant Cloud Runner queue &amp; SSE</span></div>
      <div class="route"><span><span class="method">POST</span>/mcp</span><span class="desc">Remote MCP JSON-RPC 2.0 server</span></div>
    </div>
  </main>
</body>
</html>`;
}

export function renderScalarDocsHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CVSTHRA Cloud API Reference</title>
</head>
<body>
  <script id="api-reference" data-url="/openapi.json" data-theme="kepler"></script>
  <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
</body>
</html>`;
}
