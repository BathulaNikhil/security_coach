# Release Candidate — Security Coach 0.8.0 RC1

**Status:** Candidate prepared — **not published**, not tagged.  
**Package version (pyproject / `__version__` / MCP):** `0.8.0`  
**Proposed git tag (on approval):** `v0.8.0-rc1`  
**Optional PEP 440 prerelease (on approval only):** `0.8.0rc1` — **not applied**; see versioning decision below.

## Release objective

Ship an open-source **Beta / RC1** of Security Coach suitable for controlled install from wheel/sdist, with honest automation coverage, defensive scope/SSRF gates, Prompt Library 1.0.0, and packaging hygiene from Phases 8–10.3.

## Versioning decision

| Option | Meaning | Decision for this RC1 prep |
|--------|---------|----------------------------|
| Keep `0.8.0` + tag `v0.8.0-rc1` | Matches Beta classifier and `VERSIONING.md`; tag signals RC | **Recommended** until orchestrator says otherwise |
| Bump to `0.8.0rc1` | PEP 440 pre-release for TestPyPI | **Requires explicit approval** — not applied in this phase |

## Supported installation

```bash
python3.11 -m venv .venv
source .venv/bin/activate   # or .venv/Scripts/activate on Git Bash/Windows
pip install dist/security_coach-0.8.0-py3-none-any.whl
# or from sdist after build:
# pip install dist/security_coach-0.8.0.tar.gz
security-coach doctor
security-coach catalog validate
```

Dev checkout: `pip install -e ".[dev]"`. Optional: `uv sync` using committed `uv.lock` for reproducible **developer** environments (CI uses pip today).

## Major capabilities

- 206-control catalog (70 checklist + 136 WSTG) with honest AUTOMATED/PARTIAL/MANUAL/UNSUPPORTED rollup
- Dynamic URL probes (40) with SSRF/scope/timeout/concurrency gates
- Static repo assessment (no target code execution)
- CLI + Cursor MCP sharing `AssessmentService`
- Risk (`risk-v1`), verification (callable, not a daemon), backup/restore
- Prompt Library 1.0.0 (13 prompts)
- SPA soft-404 / evidence-quality calibration (Phases 10.1–10.2)
- Production wheel excludes tests; sdist includes tests/docs for OSS validation

## Security boundaries

- http(s) only; metadata SSRF blocks; DNS/IP pinning; redirect re-scope
- Optional `SECURITY_COACH_DENY_PRIVATE=1`
- Auth/API modules **BLOCKED** without explicit flags/credentials
- Static mode does not execute build/lifecycle scripts
- Secrets redacted in findings/logs where scanners apply
- No host allowlist (product policy); operator attestation via CLI `--by` / MCP `authorization_confirmed`

## Known limitations

See `LIMITATIONS.md`. Highlights:

- Not a pentest replacement; not continuous monitoring
- Offline SCA pack is demo breadth — `NOT_AFFECTED` ≠ secure
- Most of 206 remain MANUAL
- MCP `authorization_confirmed` parameter default historically `True` — operators/agents must still attest intentionally; technical SSRF/scope gates always apply
- Platform CI is Linux GitHub Actions only (Windows validated in maintainer checkout)

## Breaking changes

None vs prior 0.8.0 Beta line in this repo. Evidence-outcome honesty changes (Phase 10.2) may change PASS→MANUAL/NA for SPA-like targets — intentional accuracy, not a silent semantic rename of catalog IDs.

## Migration notes

- SQLite schema **v4**; older DBs migrate on open (temp-DB validated in tests)
- Default installed DB: `~/.security-coach/assessments.db`
- Checkout DB: `<repo>/var/assessments.db`
- Backup before restore: `security-coach db backup`

## Verification instructions (operator)

1. Fresh venv; install wheel; `security-coach doctor` + `catalog validate`
2. `security-coach assess-repo tests/fixtures/static_safe --mode auto --profile quick --by you`
3. `security-coach status <id>` / `fix-queue` / `report`
4. Optional local authorized URL against **your** lab only
5. MCP: import `security-coach-mcp`; confirm prompts/tools register

## Release checklist (orchestrator)

- [ ] Review `docs/release/RC1_QUALITY_GATE_REPORT.md`
- [ ] Approve version strategy (`0.8.0` + tag vs `0.8.0rc1`)
- [ ] Set public `[project.urls]` forge links before PyPI
- [ ] Commit + review PR (human)
- [ ] Tag `v0.8.0-rc1` (or equivalent) — **manual**
- [ ] Optional TestPyPI upload — **manual, never CI**
- [ ] Announce LIMITATIONS + coverage honesty

## Validation evidence

Recorded in `docs/release/RC1_QUALITY_GATE_REPORT.md` (pytest, ruff, catalog, prompts, wheel/sdist, clean install, security regressions).
