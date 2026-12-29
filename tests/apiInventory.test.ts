import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { buildOpenApiSpec } from "../src/api/docs";

describe("Cloud API route inventory & OpenAPI coverage (Phase 1B.1)", () => {
  test("reconciles 100% of registered handlers and OpenAPI 3.1 operations with unique operationIds", () => {
    const root = path.resolve(import.meta.dir, "..");
    const inv = JSON.parse(
      fs.readFileSync(path.join(root, "docs/api/cloud-route-inventory.json"), "utf8")
    ) as {
      total_operations: number;
      openapi_documented_operations: number;
      category_counts: Record<string, number>;
      routes: Array<{ method: string; path: string; source: string; classification: string }>;
    };

    const actualOps = new Set<string>();
    for (const file of ["src/api/app.ts", "src/api/conversations.ts", "src/api/devices.ts", "src/api/sync.ts"]) {
      const txt = fs.readFileSync(path.join(root, file), "utf8");
      const re = /app\.(get|post|put|patch|delete)\(\s*"([^"]+)"/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(txt)) !== null) {
        actualOps.add(`${m[1].toUpperCase()} ${m[2]}`);
      }
    }

    const invOps = new Set(inv.routes.map((r) => `${r.method} ${r.path}`));
    expect(invOps.size).toBe(actualOps.size);
    for (const op of actualOps) {
      expect(invOps.has(op)).toBe(true);
    }

    const spec = buildOpenApiSpec("https://api.example.invalid");
    expect(spec.openapi).toBe("3.1.0");
    const docOps = new Set<string>();
    const opIds = new Set<string>();
    for (const [p, methods] of Object.entries(spec.paths)) {
      const norm = p.replace(/\{([^}]+)\}/g, ":$1");
      for (const [m, op] of Object.entries(methods as Record<string, { operationId?: string }>)) {
        docOps.add(`${m.toUpperCase()} ${norm}`);
        expect(op.operationId).toBeTruthy();
        expect(opIds.has(String(op.operationId))).toBe(false);
        opIds.add(String(op.operationId));
      }
    }

    expect(docOps.size).toBe(actualOps.size);
    for (const op of actualOps) {
      expect(docOps.has(op)).toBe(true);
    }

    expect(inv.total_operations).toBe(58);
    expect(inv.category_counts).toEqual({
      system_docs_health: 4,
      auth_identity: 20,
      byok_finops_quota: 5,
      runner_mcp: 6,
      projects_members_conversations: 17,
      administration: 3,
      sync: 3,
    });
    expect(
      inv.routes.find((r) => r.path === "/api/auth/dev-login")?.classification
    ).toBe("dev_only");
    expect(
      inv.routes.filter((r) => r.classification === "internal_admin").length
    ).toBe(3);
  });
});
