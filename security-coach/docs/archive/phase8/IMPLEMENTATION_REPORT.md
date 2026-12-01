# Implementation report — Phase 8

## Classification

**RELEASE_READY_WITH_LIMITATIONS**

Do **not** publish to PyPI or push a release tag without explicit human authorization.

## 1. Starting test baseline

- Reported at Phase 7 close / Phase 8 start: **162 passed**
- Engines / risk-v1 / VerificationService not rebuilt

## 2. Final regression count

```
176 passed
```

Delta: +14 Phase 8 tests (`test_phase8_release.py`, `test_phase8_migrations.py`) on top of the Phase 1–7 suite. No tests weakened.

## 3. Python versions

- Declared: `requires-python >= 3.10`
- CI matrix: **3.10, 3.11, 3.12** (Linux `ubuntu-latest`)
- Local smoke this pass: **CPython 3.11** (Windows)

## 4. Packaging format and installation

- setuptools via `pyproject.toml` → `security_coach-0.8.0-py3-none-any.whl` + sdist
- Clean venv: `pip install dist/*.whl` **OK**
- Package data included: catalogs + `advisories-offline.json` (verified via `importlib.resources`)

## 5. CLI installation

- Entry point `security-coach` **OK** (`--help`, `doctor`, `config --json`)
- Fixed argparse crash from unescaped `%` in coverage help

## 6. MCP installation

- Entry point `security-coach-mcp` present
- `from security_coach.mcp.server import main` callable; `VERSION == 0.8.0`
- Logging configured to **stderr** (stdio-safe)

## 7. Dependency audit

- Runtime: `mcp[cli]>=1.6.0,<2` only; `uv.lock` present
- `pip-audit` on smoke venv flagged **pip/setuptools toolchain** versions, not a confirmed `mcp` runtime CVE requiring a pin change
- Details: `docs/security/dependency-audit-phase8.md`
- No blind mass upgrades performed

## 8. Security audit findings

Documented in `docs/security/security-audit-phase8.md`:

| ID | Severity | Status |
|----|----------|--------|
| H1 | High | Private/loopback allowed by default — accepted for lab OSS; env to deny |
| M1 | Medium | MCP auth caller-attested — accepted with docs |
| M2 | Medium | Evidence in SQLite — redaction + operator DB hygiene |
| M3 | Medium | Version drift — **fixed** (0.8.0 sync) |
| M4 | Medium | Installed DB path / cwd confusion — **fixed** (`~/.security-coach`) |
| L1–L3 | Low | CI path, logging, transitive mcp tree — mitigated/accepted |

Also fixed: undefined `VERIFICATION_PASSED` import (ruff F821) in verification service.

## 9. Database migration results

- Live `SCHEMA_VERSION = 4` verified
- Fresh migrate → v4; idempotent re-migrate
- Staged v1/v2/v3 → v4 with dummy assessment/finding rows preserved
- Tests: `tests/unit/test_phase8_migrations.py`

## 10. Backup and restore

- `backup_database` / `restore_database` / `integrity_check` + CLI `db …`
- Roundtrip unit test; Windows connection-close fix
- Ops doc: `docs/operations/backup-restore.md`

## 11. CI/CD workflows

- `security-coach/.github/workflows/ci.yml` (standalone)
- Monorepo `.github/workflows/security-coach-ci.yml`
- Gates: install, ruff (syntax/undefined), catalog validate, pytest, doctor/config, build + wheel smoke, CLI assess-repo fixture
- **No auto-publish**

## 12. Documentation and release artifacts

Present: README, LICENSE (MIT), CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, CHANGELOG, LIMITATIONS, VERSIONING, RELEASE_CHECKLIST, workflows A–J, MCP client example, config examples (env + JSON), Phase 8 security + dependency audit notes.

## 13. Build artifact verification

- Built `security_coach-0.8.0` wheel/sdist locally
- Wheel install resolves catalogs; CLI/MCP entry points resolve
- Installed default DB (non-checkout): `~/.security-coach/assessments.db`

## 14. Known limitations

- Not all 206 controls automated; not commercial SAST
- Verification is on-demand ≠ continuous monitoring
- Private targets allowed unless denied
- MCP authorization is host-trust / caller-attested
- SQLite evidence may be sensitive — protect DB files
- See `LIMITATIONS.md`

## 15. Release blockers

- Human publish approval (intentional)
- Re-run `pip-audit` with upgraded pip/setuptools on publish day
- Confirm MCP client smoke against a real Cursor MCP host before marketing MCP broadly
- Optional: type-check (mypy/pyright) not yet a hard CI gate

## 16. Final recommendation

**RELEASE_READY_WITH_LIMITATIONS** for a **0.8.0 Beta / RC** OSS tag when maintainers approve. Suitable for responsible public source release with honest limitation docs. **Not** “production-ready enterprise” without operator hardening (deny private, DB permissions, MCP host trust).

**Do not publish without explicit authorization.**

---

## Appendix — Phase 7 summary (unchanged engines)

Phase 7 delivered `VerificationService`, schema v4, CLI/MCP verify tools, regression detection. Baseline entering Phase 7 work was 146; Phase 7 closed at **162**. See git history / prior notes for Phase 7 architecture tables.
