# Phase 26 — Security Coach 0.8.1 Release Candidate

**Verdict:** `READY_WITH_LIMITATIONS`

**Identity:** `security-coach==0.8.1` Beta · proposed tag **`v0.8.1-rc1`** (not created) · schema **v10** · honesty **25/45/134/2** · probes **71**

No commit, push, tag, publish, or deploy performed. No live-lab validation claimed. No human sign-off.

## Repository state

| Item | Value |
|------|-------|
| Branch | `main` @ `16eeffe` (up to date with `origin/main`) |
| Remote | `https://github.com/BathulaNikhil/security_coach.git` |
| Existing `v0.8*` tags | **none** (no overwrite risk) |
| HEAD package (committed) | `0.8.0` |
| Working tree package | `0.8.1` (aligned `__version__` / MCP `VERSION` / pyproject) |

## Gate results (actual)

| Gate | Result |
|------|--------|
| pytest `tests/unit` | **347 passed** |
| Ruff E9/F63/F7/F82/F401/F841 | **passed** |
| Catalog validate | **ok** 70/136/206 · probes 71 |
| Feasibility | **ok** 25/45/134/2 |
| Schema | **10** |
| Migrations + packaging + P22/P23/P25 | **30 passed** |
| Phase 24 runner | **9 PASS / 2 PARTIAL / 1 SKIP / 0 FAIL** |
| doctor (editable, refreshed) | **ok**, `package_version` **0.8.1** |
| Clean venv + wheel install | **ok** (`import_ok 0.8.1`, doctor 0.8.1, assess-repo smoke) |
| Wheel contents | **191** files; feasibility JSON present; **0** `.db`/`.env`/credentials paths |

## Artifacts (local `dist/`, not committed)

| Artifact | Size (bytes) | SHA256 |
|----------|--------------|--------|
| `security_coach-0.8.1-py3-none-any.whl` | 436316 | `0ED340BA77B0E0C3380806FC4B4C3587C08F7E79D977ABF38D8AF91CC7DB01F6` |
| `security_coach-0.8.1.tar.gz` | 619619 | `9EB5AC025931FCA52B6655C6E4475E108E359B080AD0306FE7781199004FBB84` |

Rebuild after the release commit before tagging/publishing (content may change slightly).

## Audit exclusions (do **not** commit)

- `.cursor/`
- Root Windows-only `.gitignore` (unrelated)
- `security-coach/var/**` (local DBs, scratch)
- `security-coach/dist/**`, `.venv/`, caches
- Real credentials (none found; examples use `REPLACE_*` placeholders)

## Known limitations (release blockers? **No** — honesty limits)

1. Live URL / auth / Playwright scenarios not validated without operator lab (KI-11; P24 S3/S4 PARTIAL, S6 SKIP)
2. Workspace = directory_copy, not OS sandbox (KI-02 mitigated via claims)
3. Isolated apply ≠ FIXED (KI-03)
4. ~25/206 AUTOMATED — expected honesty (KI-01)
5. mypy not in CI (KI-04)
6. Static SQL/heuristics ≠ commercial SAST

## Proposed commit message (after approval)

```
Release Security Coach 0.8.1 Beta (RC1 candidate).

Ship Phases 12–25 automation, remediation, attestation, coverage-axis honesty,
and beta hardening. Align package/MCP to 0.8.1 (schema v10; 25/45/134/2; 71 probes).
```

## Stops

1. **STOP** — explicit approval required before `git add` / `git commit`.
2. **STOP** — separate approval required before push, `v0.8.1-rc1` tag, PyPI, or GitHub Release.
