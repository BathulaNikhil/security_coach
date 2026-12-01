# Attack-path analysis (defensive)

Phase 6 builds **relationship-labeled paths** over findings and correlations. Content is for prioritization and remediation narrative only — aligned with `attack_paths.py` (no payloads, no step-by-step exploitation).

## Path confidence labels

Every path object includes `confidence_label` (exact enum):

| Label | Meaning |
|-------|---------|
| **CONFIRMED_RELATIONSHIP** | Each hop is a correlation edge with `strength=strong` and endpoint confidence ≥ MEDIUM |
| **SUPPORTED_POTENTIAL_PATH** | Chain of moderate edges and/or template narrative from Phase 4 explain, grounded in stored evidence |
| **HYPOTHETICAL_PATH** | Includes LOW-confidence findings or generic catalog narrative; clearly marked speculative |
| **INSUFFICIENT_EVIDENCE** | Cannot justify hops; return path stub with empty steps and remediation pointer to collect evidence |

**Forbidden:** labeling HYPOTHETICAL as CONFIRMED; implying successful breach.

## Path structure

```json
{
  "path_id": "…",
  "confidence_label": "SUPPORTED_POTENTIAL_PATH",
  "hops": [
    { "finding_id": "…", "role": "entry", "narrative": "…" }
  ],
  "impact_summary": "defensive blast-radius sentence",
  "remediation_first": ["finding_id", "…"],
  "limitations": ["max_depth=3", "no_runtime_validation"]
}
```

- `hops` length ≤ `MAX_ATTACK_PATH_DEPTH`.
- Total paths ≤ `MAX_ATTACK_PATHS`.
- Narratives pull from existing explain templates + correlation types; no new offensive strings in risk layer.

## Construction rules

1. Seed from highest remediation-priority canonical findings.
2. Extend only along correlation edges (no invented adjacency).
3. Stop when depth cap hit or next hop would be INSUFFICIENT tier alone.
4. If Phase 4 `attack_path` blob exists on a finding, attach as **single-hop** SUPPORTED context, not as proof of multi-hop chain.

## CLI / MCP

```bash
security-coach risk attack-paths <assessment-id>
```

MCP: `security_coach_get_attack_paths`.

Distinct from legacy `security_coach_explain_finding` / `get_attack_path` (per-check narrative). Phase 6 paths are pairwise defensive relationships with explicit classification — not unbounded exploit graphs.