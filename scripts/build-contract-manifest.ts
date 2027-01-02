import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const CONTRACTS_DIR = path.resolve(import.meta.dir, "../contracts");
const SCHEMAS_DIR = path.join(CONTRACTS_DIR, "schemas");
const FIXTURES_PATH = path.join(CONTRACTS_DIR, "fixtures/canonical-fixtures.json");
const MANIFEST_PATH = path.join(CONTRACTS_DIR, "manifest.json");

function sha256File(filePath: string): string {
  const bytes = fs.readFileSync(filePath);
  return createHash("sha256").update(bytes).digest("hex");
}

export function buildManifestObject() {
  const schemaFiles = fs
    .readdirSync(SCHEMAS_DIR)
    .filter((f) => f.endsWith(".schema.json"))
    .sort();

  const schemas: Record<string, { sha256: string; id: string; title: string }> = {};
  for (const filename of schemaFiles) {
    const fullPath = path.join(SCHEMAS_DIR, filename);
    const parsed = JSON.parse(fs.readFileSync(fullPath, "utf8")) as {
      $id?: string;
      title?: string;
    };
    schemas[filename] = {
      sha256: sha256File(fullPath),
      id: parsed.$id ?? "",
      title: parsed.title ?? "",
    };
  }

  const fixturesParsed = JSON.parse(fs.readFileSync(FIXTURES_PATH, "utf8")) as {
    fixtures: unknown[];
  };

  return {
    contract_version: "1.0.0",
    schema_dialect: "https://json-schema.org/draft/2020-12/schema",
    source_repo: "CVSCharan/cvsthra-cloud",
    compatibility_policy: {
      additive_optional_fields: "minor",
      breaking_changes: "major",
      unknown_fields: "rejected",
    },
    schemas,
    fixtures: {
      "canonical-fixtures.json": {
        sha256: sha256File(FIXTURES_PATH),
        count: fixturesParsed.fixtures.length,
      },
    },
  };
}

if (import.meta.main) {
  const manifest = buildManifestObject();
  const content = `${JSON.stringify(manifest, null, 2)}\n`;
  if (process.argv.includes("--check")) {
    const existing = fs.existsSync(MANIFEST_PATH) ? fs.readFileSync(MANIFEST_PATH, "utf8") : "";
    if (existing !== content) {
      console.error("contracts/manifest.json is out of date. Run `bun run contracts:manifest`.");
      process.exit(1);
    }
    console.log("contracts/manifest.json matches schemas and fixtures.");
  } else {
    fs.writeFileSync(MANIFEST_PATH, content, "utf8");
    console.log(`Wrote ${MANIFEST_PATH}`);
  }
}
