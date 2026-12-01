# Release Candidate — Security Coach 0.8.1 RC1

**Package version (pyproject / `__version__` / MCP):** `0.8.1`  
**Classifier:** Beta (`Development Status :: 4 - Beta`)  
**Proposed git tag (on approval only):** `v0.8.1-rc1`  
**Optional PEP 440 prerelease:** `0.8.1rc1` — **not applied** unless TestPyPI requires it  
**Schema:** v10 · Scoring: `risk-v1` · Honesty: **25 / 45 / 134 / 2** · Probes: **71**

## Versioning decision

| Option | Meaning | Status |
|--------|---------|--------|
| Keep `0.8.1` + tag `v0.8.1-rc1` | Matches Beta classifier; tag signals RC | **Recommended** |
| Bump to `0.8.1rc1` | PEP 440 pre-release for TestPyPI | Requires explicit approval — not applied |

Do **not** overwrite any existing `v0.8.1*` tag or GitHub Release (none present at Phase 26 prep).

## Explicit non-actions (until separate approval)

- No git commit until operator approval (Phase 26 gate)
- No push / tag / PyPI / GitHub Release / deploy without separate approval
- No live-lab validation claimed

## Related evidence

- Phase 25: `docs/beta/PHASE25_COMPLETE.md` (`COMPLETE_WITH_LIMITATIONS`)
- Phase 24 runner: `docs/beta/evidence/phase24_latest.json`
- Known issues: `docs/beta/KNOWN_ISSUES.md`
