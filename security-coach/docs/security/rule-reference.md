# Static rule reference (Phase 3)

Registry: `src/security_coach/static/rules.py` — **23** registered rules.

Profiles: `quick` (**3**) ⊂ `standard` (**18**) ⊂ `comprehensive` (**23**).

Some hygiene analyzers emit **more specific check IDs** than the registry umbrella (noted below). Fingerprints and remediation references still key off the finding `check_id`.

## Secrets / config / deps

| Rule ID | Lang | Sev | Conf | Profiles | CWE | Notes |
|---------|------|-----|------|----------|-----|-------|
| `static.secret.hardcoded` | multi | high | HIGH | quick+ | CWE-798 | Registry umbrella; analyzer emits `static.secret.aws_access_key_id`, `.private_key_pem`, `.api_key_assignment`, or PASS `static.secret.none` |
| `static.config.env_committed` | config | high | HIGH | quick+ | CWE-200 | Analyzer emits `static.config.env_secrets` / `.env_present` / `.env_clean` |
| `static.deps.manifest_present` | deps | info | HIGH | quick+ | — | Manifest discovery + SCA guidance |
| `static.deps.advisory_match` | deps | high | MEDIUM | standard+ | CWE-1395 | Offline advisories only |
| `static.docker.root_user` | config | medium | MEDIUM | standard+ | CWE-250 | Analyzer emits MANUAL `static.config.dockerfile_user` when no non-root USER |

## Python (AST)

| Rule ID | Category | Sev | Conf | Profiles | CWE |
|---------|----------|-----|------|----------|-----|
| `static.python.sql_injection` | injection | high | MEDIUM | standard+ | CWE-89 |
| `static.python.command_injection` | injection | high | MEDIUM | standard+ | CWE-78 |
| `static.python.unsafe_deserialize` | deserialization | medium | MEDIUM | standard+ | CWE-502 |
| `static.python.path_traversal` | file_handling | medium | MEDIUM | standard+ | CWE-22 |
| `static.python.weak_hash` | cryptography | medium | MEDIUM | standard+ | CWE-328 |
| `static.python.debug_true` | configuration | medium | MEDIUM | standard+ | CWE-489 |
| `static.python.ssrf_urlopen` | ssrf | medium | MEDIUM | standard+ | CWE-918 |

## JavaScript / TypeScript (lite)

| Rule ID | Category | Sev | Conf | Profiles | CWE |
|---------|----------|-----|------|----------|-----|
| `static.js.sql_injection` | injection | high | MEDIUM | standard+ | CWE-89 |
| `static.js.command_injection` | injection | high | MEDIUM | standard+ | CWE-78 |
| `static.js.xss_innerhtml` | injection | high | MEDIUM | standard+ | CWE-79 |
| `static.js.eval` | injection | high | MEDIUM | standard+ | CWE-95 |
| `static.js.jwt_none` | authentication | medium | MEDIUM | standard+ | CWE-347 |
| `static.js.path_traversal` | file_handling | medium | MEDIUM | standard+ | CWE-22 |

## Java (lite, comprehensive)

| Rule ID | Category | Sev | Conf | Profiles | CWE |
|---------|----------|-----|------|----------|-----|
| `static.java.sql_injection` | injection | high | LOW | comprehensive | CWE-89 |
| `static.java.unsafe_deserialize` | deserialization | high | LOW | comprehensive | CWE-502 |
| `static.java.actuator_exposure` | configuration | medium | LOW | comprehensive | CWE-200 |
| `static.java.weak_crypto` | cryptography | medium | LOW | comprehensive | CWE-327 |

## Dataflow

| Rule ID | Category | Sev | Conf | Profiles | CWE |
|---------|----------|-----|------|----------|-----|
| `static.taint.http_to_sink` | injection | high | LOW | comprehensive | CWE-20 |

Taint findings always set `evidence.confirmed = false` and document `limitation: Intra-file heuristic only; no full CFG/DFG`.

## Listing rules in code

```python
from security_coach.static.rules import list_rules, rule_ids_for_profile

list_rules(profile="standard")
rule_ids_for_profile("quick")
```
