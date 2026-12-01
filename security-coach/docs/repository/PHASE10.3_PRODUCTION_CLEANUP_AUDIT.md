# Phase 10.3 — Production Packaging & Repository Hygiene Audit

**Package:** security-coach **0.8.0**  
**Date:** 2026-12-01  
**Classification:** `PRODUCTION_PACKAGE_READY_WITH_LIMITATIONS`

## Decision

Production packaging cleanup — **not** destructive test-suite deletion.  
All tests and fixtures remain in the Git repository and CI. They are **excluded from the production wheel**.

## Before / after inventory (baseline → post-cleanup)

| Metric | Before (Phase 10.3 start) | After |
|--------|---------------------------|-------|
| Package version | 0.8.0 | 0.8.0 |
| Repo files (excl. venv/dist/cache) | ~296 | **294** |
| `src/security_coach` Python modules | 126 | **126** |
| Bundled JSON data files | 8 | **8** |
| Test modules (`test_*.py`) | 32 | **33** (+packaging) |
| Fixture files | 30 | **30** |
| Markdown under `docs/` | 54 | **55** (generic SPA doc added; target doc removed) |
| Wheel file entries | n/a | **142** (no tests) |
| Sdist file entries | n/a | **275** (includes tests + docs) |
| MANIFEST.in | absent | **added** |

## Naming audit (no mass renames)

Reviewed for unclear/duplicate modules. **No renames applied** this phase — public CLI/MCP surface and import paths preserved.

| Candidate | Notes | Action |
|-----------|-------|--------|
| `store.py` vs `storage/` | Dual persistence layers by design | Keep |
| `verify.py` | Legacy facade; CLI uses `verification/` | Keep (compat) |
| `prompts.py` | Compat shim → `promptlib` | Keep |
| `mcp/contracts.py` | Re-export of `services.responses` | Keep |
| `models.Finding` vs `core.findings` | Layered models | Keep |

## Ann Accounting artifact removal

### Deleted

| Path | Reason |
|------|--------|
| `docs/security/phase10.1-annaccounting-accuracy.md` | Target-specific assessment write-up |
| `var/annaccounting-assessment-report.md` | Generated target report (scratch) |
| `var/_ann_assess.json` | Assessment dump |
| `var/_ann_assess_out.txt` | Scratch |
| `var/_ann_cookie_tls.py` | Scratch helper |
| `var/_ann_detail.py` | Scratch helper |
| `var/_ann_detail_out.txt` | Scratch |
| `var/_ann_id.txt` | Assessment ID scratch |
| `var/_ann_reassess.json` | Reassessment dump |
| `var/_ann_reassess_check.py` | Scratch helper |
| `var/_ann_report.md` | Scratch report |
| `var/_ann_summarize.py` | Scratch helper |

### Replaced / edited

| Path | Change |
|------|--------|
| `docs/security/phase10.1-spa-soft-404-accuracy.md` | **Created** — generic SPA soft-404 product behavior (no target host/IDs) |
| `docs/security/phase10.2-evidence-quality-audit.md` | Removed target-specific wording |

`var/` remains gitignored; user `assessments.db` (if present) was **not** deleted.

## Packaging boundary

### Production wheel includes

- `security_coach` package (all runtime modules)
- `security_coach/data/*.json` (catalogs, check-map, remediation, control-intelligence, mapping-audit, advisories)
- `py.typed`
- Entry points: `security-coach`, `security-coach-mcp`

### Production wheel excludes

- `tests/` and fixtures
- `docs/`, `examples/` (except what is not packaged)
- `var/`, local DBs, scratch scripts
- `.venv/`, caches, `dist/`/`build/`
- Repository inventory/audit markdown (not under package)

### Source distribution (sdist) includes

Via `MANIFEST.in`:

- `src/security_coach/**`
- `tests/**`
- `docs/**`
- `examples/**`
- `.github/workflows/**`
- `LICENSE`, `README.md`, `pyproject.toml`, `COVERAGE.md`

### Config changes

- `pyproject.toml`: explicit package-data note; `exclude` for test package names
- `MANIFEST.in`: added
- CI (standalone + monorepo): prompt registry validation; wheel content assertion (no `tests/` leak); version `0.8.0` check on clean install; `catalog validate` from installed wheel
- `dependency_sca`: advisories load via `resolve_data_dir()` (honors `SECURITY_COACH_DATA`)

## Runtime hygiene

| Concern | Status |
|---------|--------|
| Installed DB default | `~/.security-coach/assessments.db` (not site-packages / cwd) |
| Checkout DB default | `<repo>/var/assessments.db` |
| Catalogs | Bundled package data / `SECURITY_COACH_DATA` |
| Advisories | Same resolve path as catalogs |
| Tests required at runtime? | **No** |
| User data deleted? | **No** |

## Files renamed / moved

| From | To |
|------|----|
| `docs/security/phase10.1-annaccounting-accuracy.md` | Replaced by `docs/security/phase10.1-spa-soft-404-accuracy.md` (content rewritten) |

No production Python module renames.

## Tests retained

- All prior unit tests retained
- Added `tests/unit/test_phase103_packaging.py` (wheel/sdist boundary + target-artifact absence)

## Validation results

| Gate | Result |
|------|--------|
| Pytest | **207 passed** |
| Ruff | All checks passed |
| Catalog validate | ok (206 controls, 40 probes) |
| Prompt registry | 13 prompts / library 1.0.0 |
| Build | `security_coach-0.8.0-py3-none-any.whl` + `.tar.gz` |
| Wheel contents | 142 files; **tests excluded** |
| Sdist contents | 275 files; **tests + docs included** |
| Fresh wheel install | version **0.8.0**; catalogs + advisories resolvable; CLI/MCP help; catalog validate |
| Installed DB default | `~/.security-coach/assessments.db` |
| Target-specific refs | **CLEAN** (no `annaccounting.com` / assessment IDs in sources) |

## Known limitations

- Packaging smoke does not assess live external websites.
- Editable installs may show stale metadata until reinstalled; **wheel** install reports **0.8.0**.
- `uv.lock` may be present for local/dev reproducibility; CI historically uses `pip install` (not `uv sync`). Pip/`build` remains the documented install path for wheels.
- Legacy shims (`verify.py`, `prompts.py`) retained for compatibility (naming audit only).
- Passing packaging/tests does **not** mean assessed targets are production-secure.
- No Git tag / PyPI publish in this phase (explicit authorization required).
