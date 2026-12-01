# RC1 Quality Gate Report — Security Coach 0.8.0

**Date:** 2026-12-01  
**Classification:** `RC1_READY_WITH_LIMITATIONS`  
**Package version:** `0.8.0` (unchanged)  
**Proposed tag (approval required):** `v0.8.0-rc1`  
**Proposed PEP 440 prerelease (approval required):** `0.8.0rc1` — **not applied**

No commit, push, tag, or PyPI publish was performed.

---

## 1. Git / baseline

| Item | Value |
|------|-------|
| Branch | `master` |
| State | Large uncommitted working tree (Phases 8–11 WIP); single commit history base `4fe5d1e` |
| Tags | none matching `0.8*` / `rc*` |
| `__version__` / pyproject | `0.8.0` |
| Editable metadata before refresh | could drift (`0.1.0`); after `pip install -e .` → **0.8.0** |
| User DBs | preserved (validation used `var/_p11_tmp_assessments.db` only) |

## 2. Version proposal

Keep **`0.8.0`** in packaging metadata (Beta classifier + `VERSIONING.md`).  
On orchestrator approval: create git tag **`v0.8.0-rc1`**.  
Only bump to **`0.8.0rc1`** if TestPyPI/pre-release resolution is required.

## 3. Dependency & license

| Item | Result |
|------|--------|
| Runtime deps | `mcp[cli]>=1.6.0,<2` only |
| Installed mcp | **1.30.0**, license **MIT** |
| Dev deps | pytest, ruff, build |
| pip-audit | **Not installed** — vulnerability DB audit **not run** (limitation) |
| Transitive CVE claims | **None invented** |

### uv.lock decision

- **`uv.lock` is present** in the repository (Phase 10.3 audit text was stale; corrected).
- CI uses **`pip install -e ".[dev]"`**, not `uv sync`.
- **Decision:** Keep `uv.lock` for **optional developer reproducibility**; do **not** make uv a runtime requirement; document that CI remains pip-based unless a future change adds a lock-aware job.
- Included in sdist via `MANIFEST.in` for contributors who use uv.

## 4–7. Packaging gates

| Gate | Result |
|------|--------|
| Wheel build | `security_coach-0.8.0-py3-none-any.whl` (**142** files) |
| Sdist build | `security_coach-0.8.0.tar.gz` (**282** files; +OSS policy docs vs Phase 10.3) |
| Wheel leak check | **PASS** (no `tests/` / fixtures) |
| Fresh wheel / sdist→wheel install outside repo | **PASS** (`clean_install_ok 0.8.0`) |
| Catalog + advisories from installed package | **PASS** |
| CLI/MCP `--help` from installed package | **PASS** |
| Temp DB via `SECURITY_COACH_DB` on clean install | **PASS** (`doctor`) |

CI updated to assert sdist presence and **sdist→wheel→install** smoke (standalone + monorepo workflows). **No publish job.**

## 8. Database migration / recovery

| Gate | Result |
|------|--------|
| Phase 8 migration tests | included in focused suite |
| Backup/restore unit tests | covered by `test_phase8_release` |
| User production DB | **not touched** |

Unsupported paths: encrypted off-site backup; cross-major schema without migrations (none defined beyond v4 upgrade path).

## 9. Security boundary regressions

Focused suite (**54 passed**) included: scope/safety, SPA soft-404, Phase 10.2 evidence quality, secured/evaluator policy, migrations, packaging.

Full suite: **208 passed**.

Intentional remaining product limitations (not treated as packaging blockers):

| Issue | Severity | Blocks RC1? | Notes |
|-------|----------|-------------|-------|
| MCP `authorization_confirmed` default `True` | HIGH (abuse UX) | **No** (documented limitation) | SSRF/scope still enforced; changing default is a product decision for post-RC |
| SPA soft-404 auto-PASS when fingerprints match | MEDIUM (FN risk if baseline wrong) | **No** | Desired Phase 10.1 behavior; MANUAL path remains for unconfirmed HTML |
| Evidence policy not re-validated on every persist | MEDIUM | **No** | Probe-local + manual submit gates; follow-up hardening |
| pip-audit unavailable in this run | MEDIUM (supply-chain visibility) | **No** | Explicit audit gap |
| CI platform = Linux only | LOW | **No** | Windows exercised in maintainer checkout |

## 10. E2E CLI / MCP

| Workflow | Result |
|----------|--------|
| `doctor` (temp DB) | ok, package_version 0.8.0 |
| `assess-repo` static_safe quick | assessment `c7bad735-…` |
| `status` / `fix-queue` / `report` / `risk overview` | exercised |
| MCP import / `--help` entry point | ok from clean install |
| Live third-party URL assess | **not run** (policy) |

## 11. Documentation & CI

| Item | Result |
|------|--------|
| README coverage honesty | updated to **24 / 26 / 154 / 2** |
| SECURITY.md | clarified attestation vs no host allowlist |
| LIMITATIONS.md | automation table aligned |
| CHANGELOG | Phase 9–10.3 folded into `[0.8.0]`; Unreleased = publish/tag only |
| CI | pytest, ruff, catalog, prompts, wheel leak, sdist→wheel, CLI smoke |
| Doc overclaims | no “206 automated” / pentest / continuous verify claims found in core docs |

## 12. Test / lint counts

| Metric | Value |
|--------|-------|
| Focused security/packaging | 54 passed |
| Full pytest | **208 passed** |
| Ruff | clean |
| Catalog validate | ok |
| Prompt registry | 13 / 1.0.0 |

## 13. Confirmed blockers resolved this phase

1. CI missing sdist→wheel install smoke → **fixed**
2. Changelog `[Unreleased]` vs frozen 0.8.0 honesty → **folded into `[0.8.0]`**
3. Stale README/LIMITATIONS automation counts → **updated**
4. SECURITY.md “no authorize step” vs MCP attestation language → **clarified**
5. MANIFEST missing OSS policy docs → **CHANGELOG/SECURITY/LIMITATIONS/… included**
6. `__version__` sync assertion → **strengthened** (skip if stale editable metadata)

## 14. Remaining limitations (do not block RC1 tag prep)

- Not a pentest / continuous monitor / full SAST / complete CVE DB
- MCP attestation default / private-IP default lab posture
- No pip-audit in this gate run
- No public forge URLs in `project.urls` (no git remote configured)
- Large uncommitted tree — human review/commit still required before tag

## 15. Files created or modified (Phase 11)

### Created
- `docs/release/RELEASE_CANDIDATE_0.8.0_RC1.md`
- `docs/release/RC1_QUALITY_GATE_REPORT.md`
- `var/_p11_*.sh` / `var/_p11_*.py` (local validation helpers; gitignored patterns)

### Modified
- `.github/workflows/ci.yml`
- `../.github/workflows/security-coach-ci.yml` (monorepo)
- `pyproject.toml` (urls placeholders, comments)
- `MANIFEST.in`
- `CHANGELOG.md`
- `README.md`
- `SECURITY.md`
- `LIMITATIONS.md`
- `docs/repository/PHASE10.3_PRODUCTION_CLEANUP_AUDIT.md` (uv.lock note)
- `tests/unit/test_phase8_release.py`
- `tests/unit/test_phase103_packaging.py`

## Exact commands (validation)

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests
security-coach catalog validate
python -c "from security_coach.promptlib.registry import registry_manifest; print(registry_manifest())"
python -m build
python var/_p11_sdist_smoke.py
SECURITY_COACH_DB=./var/_p11_tmp_assessments.db security-coach assess-repo tests/fixtures/static_safe --mode auto --profile quick --by p11-rc1
```

## Classification rationale

**`RC1_READY_WITH_LIMITATIONS`** — packaging, tests, catalog/prompts, sdist reproducibility, and release docs are green; remaining items are documented product/process limitations, not unresolved critical packaging defects. **Do not publish or tag without explicit orchestrator approval.**
