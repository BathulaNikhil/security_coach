# Phase 9 — Cleanup audit

**Date:** 2026-12-01  
**Package:** Security Coach `0.8.0` Beta · Prompt Library `1.0.0`  
**Starting test baseline (verified):** **189 passed**

## Method

- Regenerated filesystem inventory before changes.
- Classified Keep / Consolidate / Archive / Remove / Review with import, CI, and doc evidence.
- Did **not** delete Review items (`verify.py` legacy facade, fixtures, catalogs, `prompts.py` shim).

## Before / after counts

| Metric | Before | After |
|--------|-------:|------:|
| Indexed files (excl. venv/cache/db/dist) | **249** | **251** (final regen) |
| Empty placeholder dirs | 2 (`docs/guides`, `scripts`) | **0** |
| Pytest | **189 passed** | **189 passed** |
| Package build / clean wheel install | — | **OK** (`0.8.0`) |

File count rose slightly because archive + docs index + cleanup audit were **added** while empty dirs and obsolete allowlist were removed (clarity over minimal file count).

Exclusions unchanged: `.venv`, `__pycache__`, `.pytest_cache`, `dist`, `build`, `*.egg-info`, `*.db`, `.git`, `.ruff_cache`.

## Removed

| Path | Reason |
|------|--------|
| `docs/guides/` (empty) | Empty placeholder; no files; not referenced |
| `scripts/` (empty) | Empty; conflicts with lab “no scripts/ tree” preference; no tracked content |
| `var/allowlist.runtime.json` | Zero Python consumers; allowlist removed (TD-002); obsolete runtime remnant |
| `var/generate_*.py` | Duplicates relocated to tracked `docs/repository/` (`var/` is gitignored) |
| `var/_phase9_audit.sh`, `var/_p9_baseline.txt` | Temporary audit scratch |

## Archived

| From | To | Reason |
|------|----|--------|
| `IMPLEMENTATION_REPORT.md` | `docs/archive/phase8/` | Historical Phase 8 report; not primary docs |
| `IMPLEMENTATION_STATUS.md` | `docs/archive/phase8/` | Historical gate snapshot |
| `docs/architecture/current-state.md` (stale metrics) | `docs/archive/architecture/current-state.md` | Stale test counts; living stub restored at architecture path |
| `docs/architecture/implementation-plan.md` | `docs/archive/architecture/` + living pointer | Superseded by release checklist / CHANGELOG |

## Consolidated / relocated

| Item | Action |
|------|--------|
| Inventory generators | Now `docs/repository/generate_*.py` (versionable) |
| Docs navigation | Added `docs/README.md` + `docs/archive/README.md` |
| README Docs section | Points to docs index + archive + inventory |
| `.gitignore` | Exception for intentional fixture `.env` under `tests/fixtures/` |

## Retained (explicit)

| Path | Reason |
|------|--------|
| `src/security_coach/verify.py` | Legacy facade over `VerificationService` — keep for API compatibility |
| `src/security_coach/prompts.py` | Documented shim; tests assert compat |
| `tests/fixtures/static_safe`, `static_vuln`, `vuln_repo` | Active CI/test references |
| `COVERAGE.md` | Generated matrix snapshot; regenerate via CLI |
| All catalogs under `src/security_coach/data/` | Package data |
| `list_effective_allowlist()` stub | Deprecated API compatibility (returns `[]`) |

## Modified (cleanup-related)

- `.gitignore`, `README.md`, `CHANGELOG.md`
- `docs/architecture/current-state.md`, `implementation-plan.md` (pointers)
- `docs/prompts/PROMPT_*.md` (generator paths)
- `docs/repository/*` generators + inventory regen
- New: `docs/repository/CLEANUP_AUDIT.md`, `docs/README.md`, `docs/archive/**`

## Manual review (not deleted)

1. Whether to stop tracking `COVERAGE.md` and always regenerate in CI (left tracked for contributor convenience).
2. Whether to remove deprecated `list_effective_allowlist` in a future major version.
3. Whether `verify.py` should be marked deprecated in docs only (kept).

## Security hygiene

- No real credentials found in examples.
- Fixture `.env` contains only fake keys for secret-detection tests; gitignore exception documented.
- Local `var/assessments.db` remains gitignored.
- No dependency mass-upgrades performed.

## Validation checklist

- [x] Full pytest — **189 passed**
- [x] Ruff — all checks passed
- [x] Catalog validate — ok
- [x] Prompt registry — 13 prompts
- [x] Inventory regenerated — **251** files
- [x] Package build + wheel install smoke — OK (`security-coach --help`, version 0.8.0)
