# Dependency analysis (Phase 3)

Two layers — neither installs packages or calls the network for CVE feeds.

## 1. Manifest presence (`static.deps.manifest_present`)

Module: `static/analyzers/dependency_manifest.py`

- Detects known manifests (`requirements.txt`, `package-lock.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`, …).
- Emits INFO/MANUAL guidance pointing operators at ecosystem audit tools.
- **Does not** invent CVE numbers from filenames alone.

## 2. Offline advisory match (`static.deps.advisory_match`)

Module: `static/analyzers/dependency_sca.py`  
Data: `src/security_coach/data/advisories-offline.json`

| Outcome | Meaning |
|---------|---------|
| `VULNERABLE` | Installed pin matches an offline advisory range → FAIL |
| `ADVISORY_UNAVAILABLE` | Pack missing/unreadable → MANUAL; cannot claim secure or vulnerable |
| `UNKNOWN` | No pinned deps parsed from supported files → MANUAL |
| (no match) | Explicitly **not** treated as secure |

### Supported pin sources (current)

- `requirements.txt` lines with `name==version`
- `package-lock.json` packages / dependencies maps (no `npm install`)

### Version matcher

Small offline matcher: exact version, `<=x.y.z`, `<x.y.z`, `>=x.y.z`. Not a full SemVer range engine.

### Pack honesty

The shipped pack is a **demo offline set** for deterministic tests (`generated_at`, few advisories). It is **not** a complete CVE/OSV database. Absence of a hit never means the dependency is safe.

### Profile gating

- `quick` — manifests only (no advisory match rule)
- `standard` / `comprehensive` — advisory match enabled

```bash
security-coach assess-repo ./repo --profile standard
```
