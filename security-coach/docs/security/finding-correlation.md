# Finding correlation

Typed **relationships between findings** within one assessment (optional cross-assessment compare is out of Phase 6 scope unless explicitly enabled later).

Correlation is defensive: it explains shared root causes and fix batching — not multi-step attack choreography.

## Relationship types

| Type | Semantics | Minimum evidence |
|------|-----------|------------------|
| `same_root_cause` | One misconfiguration or missing control drives both signals | Shared asset id (URL path, file path, or control_id) + overlapping evidence key |
| `same_asset` | Same target object, different check classes | Identical normalized `target` or `file_path` + line window overlap optional |
| `control_dependency` | Catalog A must pass for B to be meaningful | Both `control_id` links present in intelligence metadata |
| `exposure_amplifies` | Exposure finding increases impact narrative of another | Exposure finding HIGH confidence + linked asset on second finding |
| `static_dynamic_echo` | Static and dynamic describe same weakness class | Matching rule/check family prefix + same asset scope |
| `independent` | Explicitly no edge (default absence) | — |

Edges store: `from_id`, `to_id`, `type`, `strength` (`strong` \| `moderate` \| `weak`), `evidence_refs[]`, `correlation_id`.

## Evidence requirements

- Every non-`independent` edge lists **at least one** `evidence_refs` pointer (finding evidence field paths or shared fingerprint).
- `strength=strong` requires both endpoints confidence ≥ **MEDIUM** and DIRECT or HIGH-tier static/dynamic proof on at least one side.
- Edges involving **INSUFFICIENT** confidence are not emitted; log `skipped_correlation` in build meta.

## False-correlation prevention

| Guard | Rule |
|-------|------|
| **Fingerprint-only** | Same `fingerprint` → duplicate pipeline, not correlation (see `duplicate-detection.md`) |
| **Category spam** | Do not connect all `static.*` findings solely because engine is static |
| **Transitive closure** | No automatic multi-hop inference; depth ≤ 1 edge per pair in v1 output |
| **Symmetry** | Undirected types stored once with `canonical_order` (lexicographic finding ids) |
| **Budget** | Respect `MAX_CORRELATION_CANDIDATES` / `MAX_CORRELATIONS_OUT`; truncate with stable ordering |
| **Severity inflation** | Correlation does not raise technical severity A without new evidence |

Human reviewer can add `manual_correlation` in future workflows; v1 is machine rules only.

## Output

Correlation graph is a **flat edge list**, not a visual exploit map. Optional `clusters[]` group ids for reporting.

## CLI / MCP

```bash
security-coach risk correlations <assessment-id>
```

MCP: `security_coach_get_correlations`.