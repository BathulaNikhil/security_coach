# Duplicate detection

Groups findings that describe the **same underlying issue** so operators fix once and risk scoring does not double-count. **Original finding rows are never deleted** from assessment storage.

## Classification

| Class | Definition | Risk handling |
|-------|------------|---------------|
| **exact** | Same normalized fingerprint (line-agnostic where engine supports it) | One **canonical** finding; others `duplicate_of` |
| **likely** | Same check/rule family + same asset key + equivalent evidence hash | Canonical + `likely_duplicate_of` |
| **related** | Overlapping asset or control, different check ids — same theme, not same defect | Keep independent scores; link via correlation `same_asset` |
| **independent** | No match | Full standalone treatment |

Asset keys (placeholder normalization):

- URL assessments: `scheme + host + path` (query stripped unless check-specific).
- Repo assessments: repo-relative `file_path` + rule/check id.

## Preserve originals

- Storage retains **every** engine-emitted finding.
- Risk build adds `dedupe`: `{ "role": "canonical" \| "duplicate", "group_id", "class", "canonical_finding_id" }`.
- Reports may collapse **display** to canonical ids; export APIs include `include_duplicates=true` to show all rows.

## Canonical selection

When multiple members in a group:

1. Prefer highest **finding-confidence** tier.
2. Then newest evidence timestamp.
3. Then lexicographically smallest `finding_id` (stable tie-break).

Duplicates inherit composite **display** from canonical for queue sorting but retain their own ids in audit trails.

## Limits

`MAX_DUPLICATE_GROUPS` caps emitted groups; excess findings stay `independent` with `truncated_dedupe: true`.

## CLI / MCP

```bash
security-coach risk duplicates <assessment-id>
```

MCP: `security_coach_get_duplicate_groups`.

## Relation to static engine

Static runner may pre-mark `evidence.deduplicated` at ingest; Phase 6 reconciles with assessment-wide rules so cross-engine duplicates (e.g. static + dynamic echo) use **likely** class when fingerprints differ.