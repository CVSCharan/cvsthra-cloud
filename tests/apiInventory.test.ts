import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";

describe("Cloud API route inventory (Phase 1B.1)", () => {
  test("reconciles 100% of registered handlers in app.ts and conversations.ts", () => {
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
    for (const file of ["src/api/app.ts", "src/api/conversations.ts"]) {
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

    expect(inv.total_operations).toBe(46);
    expect(inv.category_counts).toEqual({
      system_docs_health: 4,
      auth_identity: 11,
      byok_finops_quota: 5,
      runner_mcp: 6,
      projects_members_conversations: 17,
      administration: 3,
    });
    expect(
      inv.routes.find((r) => r.path === "/api/auth/dev-login")?.classification
    ).toBe("dev_only");
    expect(
      inv.routes.filter((r) => r.classification === "internal_admin").length
    ).toBe(3);
  });
});
