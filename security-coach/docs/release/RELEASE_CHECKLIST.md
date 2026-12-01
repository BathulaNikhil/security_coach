# Release checklist (Phase 8)

Use this before tagging or publishing `security-coach` to PyPI. **No auto-publish** — a human (orchestrator) runs gates and approves the release.

## Pre-release gates

### 1. Version and changelog

- [ ] `pyproject.toml` `[project].version` bumped by **orchestrator** (not drive-by doc edits).
- [ ] `CHANGELOG.md` has a dated `[x.y.z]` section; `[Unreleased]` trimmed or emptied.
- [ ] `src/security_coach/mcp/server.py` `VERSION` aligned per `docs/release/VERSIONING.md`.
- [ ] Git tag matches package version (e.g. `v0.2.0`).

### 2. Tests and install smoke

- [ ] `pip install -e ".[dev]"` (clean venv).
- [ ] `security-coach catalog validate`
- [ ] `pytest -q` (full suite green).
- [ ] CLI smoke:
  - `security-coach --help`
  - `security-coach coverage`
  - `security-coach assess-repo tests/fixtures/static_safe --mode auto --by release-check`
  - `security-coach doctor` and `security-coach db backup`
- [ ] MCP smoke: `python -m security_coach.mcp.server` starts (stdio); client lists tools once.
- [ ] Ops smoke: `security-coach doctor`, `security-coach db backup --dest ./var/release-drill.db` (see `docs/operations/backup-restore.md`).

### 3. Migrations / persistence

- [ ] Fresh DB: delete test DB path; run one assessment; confirm `SCHEMA_VERSION` in `storage/migrations.py` applied (currently **v4** after Phase 7).
- [ ] Upgrade path: open an older test DB copy (if kept) and run an assessment or `migrate()` via normal startup; no silent data loss.
- [ ] Document migration notes in `CHANGELOG.md` if schema changed.

### 4. Security review

- [ ] Complete `docs/security/security-audit-phase8.md` (orchestrator fills findings from live review).
- [ ] No credentials in repo, samples, or committed DBs.
- [ ] `LIMITATIONS.md` and README still state honest automation bounds (not full SAST; not continuous monitoring).
- [ ] Dependencies reviewed (`pip install` / lockfile policy if adopted).

### 5. CI (optional but recommended)

- [ ] `.github/workflows/ci.yml` green on release commit (parent repo path `security-coach/`).

### 6. Publish (manual)

- [ ] Build: `python -m build` (when publishing workflow exists).
- [ ] Upload to PyPI only after explicit approval — **no** CI auto-publish without maintainer sign-off.
- [ ] Post-release: verify `pip install security-coach==<version>` and repeat minimal smoke.

## Out of scope for “release complete”

- Claiming 206/206 automated assessments.
- Marketing continuous monitoring (Phase 7 verify is **on-demand**).
- Replacing human penetration testing or enterprise SAST.