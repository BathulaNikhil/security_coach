# Static analysis (Phase 3)

Security Coach Mode B (`assess-repo`) is a **bounded, offline, non-executing** static pass over a local repository. It is defensive hygiene + heuristic SAST-lite — **not** a claim of full SAST coverage or production readiness.

## What it does

1. Resolve repo root; refuse non-directories.
2. Walk text-like files under the root (skip `.git`, `node_modules`, venvs, build caches, symlinks).
3. Run analyzers selected by profile (`quick` / `standard` / `comprehensive`).
4. Attach evidence (`path`, `line`, `snippet_redacted`, `fingerprint`, `confidence`).
5. Optionally attach guided MANUAL catalog findings when `--mode full` (default).

## What it does not do

- Execute application or test code from the target repo
- `pip install` / `npm install` or download packages
- Call live CVE/OSV APIs (uses `data/advisories-offline.json` only)
- Build a confirmed interprocedural CFG/DFG
- Guarantee absence of vulnerabilities when no findings emit

## Confidence model (static findings)

| Signal | Typical confidence | Meaning |
|--------|--------------------|---------|
| Secrets / `.env` key patterns | HIGH | Pattern match with redacted markers |
| Python AST sinks | MEDIUM | Structural heuristic; confirm parameterization |
| JS/TS regex rules | MEDIUM | Pattern match; confirm source reaches sink |
| Java heuristics | LOW | Lite patterns; manual confirm |
| Taint co-occurrence | LOW + `confirmed=False` | Same-file SOURCE and SINK only |
| Advisory match | MEDIUM | Offline pack hit; pack is not complete CVE coverage |
| No advisory match | — | **Not** a secure verdict |

## Profiles (honest scope)

- **quick** — secrets, committed env, manifest discovery.
- **standard** — adds Python/JS injection-class heuristics and offline SCA matches.
- **comprehensive** — adds Java heuristics and taint heuristics. Still not a commercial SAST replacement.

See `docs/architecture/static-engine.md` and `docs/security/rule-reference.md`.

## Mapping to the 206 catalog

Static rules may carry `control_ids` / checklist hints on findings, but **automated static mappings in check-map remain 0** in this phase. Catalog PASS still follows Phase 1 evaluation policy (DIRECT/PARTIAL/INDIRECT/UNSUPPORTED). Do not treat a static FAIL as an automatic control PASS elsewhere.
