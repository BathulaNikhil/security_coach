# Combined assessment (static + dynamic)

Orchestrates both engines into one stored assessment without duplicating engine logic.

## Entry points

| Surface | Call |
|---------|------|
| CLI | Project assess flags on `security-coach assess` (repo + URL) |
| MCP | `security_coach_assess_project` |
| Service | `AssessmentService.assess_project` |
| Runner | `static/runner.py` → `run_project_assessment` |

Requires at least one of `repository_path` or `target_url`. URL side needs `authorization_confirmed=true` (MCP default).

## Orchestration

1. **Static** (if `repo_path`): `run_repo_assessment` with `mode=auto`, selected `profile`.
2. **Dynamic** (if `target_url`): `run_assessment` with `mode=auto`, `include_manual_guides=False`, same `profile`.
3. **Merge**: `_merge_project_findings` — dedupe by fingerprint/check key; tag `evidence.engine` and `engine_provenance`; siblings keep first evidence body.
4. **Manual layer**: If outer `mode=full`, append `manual_guide_findings(only_uncovered=True)`.

Failed engines are recorded in `meta.engines_skipped`; the other engine still runs.

## Provenance (`assessment.meta`)

| Field | Role |
|-------|------|
| `kind` | `project` |
| `profile` | `quick` \| `standard` \| `comprehensive` |
| `engines` | Engines that ran successfully |
| `engines_skipped` | Not requested or error |
| `engine_results` | Per-engine summary + nested assessment_id |
| `merge` | Dedup counts |
| `correlation_note` | Dedupe rules |
| `stack` | Merged stack detection |

Finding-level: `evidence.engine`, `evidence.engine_provenance`, optional `deduplicated` / `sibling_engines`.

Control evaluation (`control_evaluator`) does not collapse unrelated findings into Pass/Fail.

## Profile

Shared across static and dynamic runs in one project assessment. Default: **`comprehensive`**. Narrowing profile reduces both probe and rule sets (see dynamic/static profile docs).

## Phase 5 coverage link

After a combined run, use:

```bash
security-coach coverage --assessment-id <id> --json
```

Per-control results use intelligence automation levels — missing probe/static evidence yields **Manual**, not Pass.