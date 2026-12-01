# False-positive policy (static Phase 3)

Static findings are **hypotheses with confidence**, not courtroom verdicts. Treat them accordingly.

## Design choices that reduce false certainty

1. **Confidence tags** on evidence (`HIGH` / `MEDIUM` / `LOW`).
2. **Taint never claims confirmation** — `confirmed=False` + explicit limitation string.
3. **No advisory match ≠ secure** — silence is not a PASS for SCA.
4. **Missing advisory pack → MANUAL** (`ADVISORY_UNAVAILABLE`), never fabricated VULNERABLE/PASS.
5. **Fingerprints ignore line numbers** so churn does not multiply “new” findings.
6. **Analyzer isolation** — one broken parser/analyzer does not invent results for others.
7. **Check-map static mappings = 0** — static FAILs do not auto-mint catalog PASS.

## How to triage

| Finding class | Likely FP cause | Operator action |
|---------------|-----------------|-----------------|
| Python/JS injection | String build in tests / migrations / safe wrappers | Confirm sink uses bound parameters; mark review |
| `eval` / `innerHTML` | Framework/template false hit | Confirm context; encode or remove |
| Java heuristics | Broad regex | Manual confirm (LOW confidence by design) |
| Taint `http_to_sink` | Same-file co-occurrence without real flow | Trace manually; do not treat as confirmed DFG |
| Secrets | Example keys / docs | Ensure markers are fake; keep out of prod trees |
| SCA match | Demo offline pack only | Verify against real advisory DB before patch urgency |

## What we will not do

- Suppress findings silently to inflate “Secured”
- Upgrade LOW/`confirmed=False` taint to HIGH without analysis changes
- Claim full SAST or production readiness because unit tests are green

## Reporting honesty

Document FPs in remediation notes or MANUAL submits. Prefer fixing true positives; when dismissing, record why the sink is safe.
