# Static engine (Mode B) — Phase 3

Pipeline:

```text
REPO → bounded walk → parsers/analyzers → findings + fingerprints → evaluate → report
```

Implementation:

| Piece | Path |
|-------|------|
| Runner (walk + assess) | `src/security_coach/static/runner.py` |
| Engine (orchestrator) | `src/security_coach/static/engine.py` |
| Rule registry | `src/security_coach/static/rules.py` |
| Profiles | `src/security_coach/static/profiles.py` |
| Fingerprints | `src/security_coach/static/fingerprint.py` |
| Parsers | `src/security_coach/static/parsers/` (`python_ast`, `javascript`, `java_lite`) |
| Analyzers | `src/security_coach/static/analyzers/` |
| Offline advisories | `src/security_coach/data/advisories-offline.json` |
| CLI entry | `security-coach assess-repo` |

## Safety invariants

- **Never executes** repository code (`meta.static.executes_code = false`).
- **Never installs** dependencies (`installs_dependencies = false`).
- Bounded walk: skip vendor/cache dirs, max **2000** files, **512 KiB** per file, no symlink follow.
- One analyzer exception → logged in `analyzers_errors`; other analyzers continue.
- Not a full commercial SAST substitute.

## Profiles (`assess-repo --profile`)

| Profile | Rule IDs (registry) | Behavior |
|---------|---------------------|----------|
| `quick` | **3** | Secrets + committed env + dependency manifest presence |
| `standard` | **18** | Quick + Python/JS heuristics + offline advisory match + Dockerfile rule |
| `comprehensive` | **23** (default) | All rules including Java heuristics + intra-file taint |

```bash
security-coach assess-repo ./my-repo --profile quick
security-coach assess-repo ./my-repo --profile standard
security-coach assess-repo ./my-repo --profile comprehensive
```

Default profile is **`comprehensive`**. Hygiene analyzers (secrets / config / manifests) always run; language / SCA / taint analyzers gate on selected rule IDs.

## Analyzers

| Analyzer | Module | Notes |
|----------|--------|-------|
| Secrets | `analyzers/secrets.py` | High-confidence patterns; values redacted |
| Config hygiene | `analyzers/config_hygiene.py` | `.env` secret keys; Dockerfile USER (MANUAL) |
| Dependency manifests | `analyzers/dependency_manifest.py` | Presence + SCA guidance (no CVE invention) |
| Dependency SCA | `analyzers/dependency_sca.py` | Offline pack match only |
| Python | `analyzers/python_security.py` | AST-based heuristics |
| JavaScript/TS | `analyzers/javascript_security.py` | Lite regex heuristics |
| Java | `analyzers/java_security.py` | Lite heuristics (comprehensive) |
| Dataflow / taint | `analyzers/dataflow.py` | Intra-file SOURCE→SINK co-occurrence; `confirmed=False` |

## Languages

| Language | Parser | Analyzer depth |
|----------|--------|----------------|
| Python | `ast` via `parsers/python_ast.py` | Strongest of the set |
| JS / TS | lite `parsers/javascript.py` | Heuristic patterns |
| Java | lite `parsers/java_lite.py` | Heuristic patterns |

## Fingerprints

`fingerprint.finding_fingerprint` hashes `rule_id|rel_path|normalized_snippet|extra` — **line numbers are ignored** so moved code keeps identity.
