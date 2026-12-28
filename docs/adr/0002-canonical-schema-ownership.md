# ADR-0002: Canonical Schema Ownership & Cross-Surface Contracts

- **Status:** `PROPOSED (Phase 1B.1)`
- **Date:** 2026-12-28
- **Baseline:** `cvsthra-gateway` `main` @ `7b16c5d`, `cvsthra-cloud` `feat/phase-1b-integration` @ `ce3530a`

## Context

`cvsthra-gateway` (Python / FastAPI / Pydantic v2), `cvsthra-cloud` (TypeScript / Bun / Zod), and future `cvsthra-desktop` / `cvsthra-mobile` clients share core resource contracts (provider metadata, routing policies, usage/unknown-cost snapshots, synchronization envelopes, error envelopes). Duplicating hand-written Pydantic and Zod definitions causes schema drift.

## Options Evaluated

| Option | Interoperability | Offline Gateway | Independent Release | Dependency / Supply Chain | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A. Dedicated 3rd repo + npm/PyPI package** | Strong | Requires vendored/cached pkg | Coupled to pkg publish | High packaging & registry overhead | **Deferred** (until public cutover) |
| **B. Cloud-owned TS types consumed by Gateway** | Weak for Python | Breaks offline independence | Couples Gateway to Cloud | Wrong dependency direction | **Rejected** |
| **C. Language-neutral JSON Schema (`2020-12`) + deterministic Python/TS validation** | Strong (Python + TS) | Full offline independence | Independent release cycles | Zero new runtime deps | **RECOMMENDED** |
| **D. Repo-native schemas + manual cross-repo tests** | Moderate | Full offline independence | Independent | High manual drift risk | **Rejected** |

## Decision

Adopt **Option C**:
1. **Single authoritative source:** Shared cross-surface entities are defined once as language-neutral JSON Schema (`2020-12`) files under `contracts/schemas/` (versioned via `$id` and `contract_version`, e.g. `1.0.0`).
2. **Surface-specific APIs stay local:** Gateway-specific and Cloud-specific endpoints remain in their respective OpenAPI documents.
3. **Strict secret exclusion:** Shared schemas forbid raw API keys, OAuth refresh tokens, and credential values (`additionalProperties: false`); only sanitized `credential_ref` / `credential_present` / masked hints are permitted.
4. **No premature repo/package creation:** Do not create a 3rd repository or publish `@cvsthra/contracts` / `@orp/contracts` until contract stability and namespace clearance are approved.
