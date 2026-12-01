# PHASE25 — Security Coach 0.8.1 Beta Hardening

**Verdict:** `COMPLETE_WITH_LIMITATIONS`

**Package:** `0.8.1` · Schema **v10** · Honesty **25 / 45 / 134 / 2** · Probes **71**

No commit / push / publish / tag / deploy performed. No live lab validation and no human sign-off claimed.

## What changed

| Area | Outcome |
|------|---------|
| Coverage axes | `metric_axes` separates theoretical_feasibility, implemented_probes, automation_classification, validated_assessment_coverage |
| Workspace isolation | Still `directory_copy` (no OS sandbox); UUID jail + symlink reject + source fingerprint integrity; clearer `isolation_claims` |
| Static SQL | `execute`/`executemany` sinks; assignment-only LOW; bound-parameter execute skipped |
| Profiles | `profile_limitations` on assess-repo meta; CLI help documents quick omissions |
| Fixtures | Expanded vuln/secure SQL fixtures; Phase 25 FP/FN tests |
| Live lab | `scripts/live_lab_harness.py` — **REFUSED** without `SECURITY_COACH_LAB_AUTHORIZED=1` + URL |

## Gate results (actual)

| Gate | Result |
|------|--------|
| `pytest tests/unit` | **347 passed** |
| Ruff `E9,F63,F7,F82,F401,F841` | **All checks passed** |
| Catalog validate | **ok** — 70 / 136 / 206; probes 71 |
| Feasibility registry | **ok** — baseline 25/45/134/2 |
| Migrations + packaging + Phase 22/23 focused | **24 passed** (migrations, packaging, e2e, beta pilot) |
| Phase 24 validation runner | **PASS 9 / PARTIAL 2 / SKIP 1 / FAIL 0** (S3/S4 PARTIAL, S6 SKIP — no operator lab) |
| `python -m build` | **security_coach-0.8.1** sdist + wheel |
| Live lab harness (unauthorized) | **REFUSED** exit 2 |

## Coverage reporting (not a single %)

- Automation classification (catalog honesty): AUTOMATED **25**, PARTIAL **45**, MANUAL **134**, UNSUPPORTED **2**
- Validated assessment coverage: only when `assessment_id` supplied — not inferred from catalog %
- KI-01 mitigated via axis separation (counts unchanged)

## Remaining risks / limitations

1. Workspace is **not** an OS/container sandbox (KI-02 mitigated via honesty, not stronger isolation product).
2. Live URL / auth / Playwright scenarios still require operator lab (KI-11 open; harness ready).
3. Static analysis remains heuristic — not commercial SAST; ORM/DSL patterns unsupported.
4. Isolated apply ≠ FIXED / live verified (KI-03 open).
5. mypy still not in CI (KI-04).

## KI register updates

- KI-01, KI-02, KI-07, KI-09, KI-10 → **Mitigated** (see `docs/beta/KNOWN_ISSUES.md`)
- KI-11 remains Open (harness gated; no unauthorized run)

## Explicit non-claims

- No fabricated live validation
- No human acceptance sign-off
- No PyPI publish / git tag / deploy
