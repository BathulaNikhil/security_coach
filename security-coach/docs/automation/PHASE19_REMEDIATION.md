# Phase 19 — Intelligent Remediation & Patch Proposals

**Package:** 0.8.0  
**Schema:** v9 (`remediation_records`, `patch_proposals`, `patch_validations`, `remediation_decisions`)

## Principle

Security Coach produces **reviewable remediation proposals**. It does **not** automatically modify the working repository, commit, push, deploy, or mark findings `FIXED`.

Lifecycle:

`Finding → Remediation → Patch Proposal → Patch Validation → Developer Approval → Application (external/future) → Phase 18 Replay → Verified Fix`

## Architecture

| Layer | Role |
|---|---|
| RCA (`remediation/rca.py`) | Evidence-driven root cause + confidence |
| Knowledge (`remediation/knowledge.py`) | Catalog + family + stack hints |
| AI adapters (`remediation/ai/`) | Null / local template / external stub |
| Patch engine (`remediation/patch/`) | Deterministic/AI/manual proposals + safety |
| Service | Shared CLI/MCP orchestration; persists in assessment meta |

## Confidence

`HIGH` | `MEDIUM` | `LOW` | `INSUFFICIENT_EVIDENCE`

HIGH requires confirmed source attribution + Fail + strong family evidence. LLM/template narrative never elevates confidence alone. Dynamic findings without source stay LOW / guidance-only.

## Patch modes

| Mode | Behavior |
|---|---|
| `DETERMINISTIC` | Narrow static rules with confirmed repo source (annotation hunks) |
| `AI_ASSISTED` | Template/external proposal after validation |
| `MANUAL_GUIDANCE` | Catalog/stack guidance; no diff |
| `UNSUPPORTED` | Cannot safely propose |

Default for most dynamic findings: **MANUAL_GUIDANCE**.

## AI / privacy

- External AI **disabled by default** (`SECURITY_COACH_AI_ENABLED`).
- `--share-external` consent required for external provider.
- Secrets redacted; prompt-injection markers stripped.
- Repo content treated as untrusted.
- External HTTP adapter is present but **not connected** in Phase 19 (no silent network I/O).

## Validation

Static checks only: diff headers, path bounds, stale context.  
`--allow-run-tests` records a **refusal** — repository scripts/hooks are not executed.

Passing validation ≠ FIXED.

## CLI / MCP

```text
security-coach remediate list|inspect|generate|history|verify-plan ...
security-coach patch generate|inspect|validate|approve|reject ...
```

MCP: `security_coach_*` equivalents via `list_phase19_tool_names()`.

## Example — guidance without patch

`headers.csp` Fail with header evidence but no source file → remediation `RECOMMENDATION_READY` / `MANUAL_GUIDANCE`, investigation checklist, **no unified diff**.
