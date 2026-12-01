# Dynamic engine (Mode A) — Phase 2

Pipeline:

```text
TARGET → scope/DNS/IP → safe request → probes → evidence → evaluate → report
```

Implementation:

| Piece | Path |
|-------|------|
| Pipeline | `src/security_coach/dynamic/pipeline.py` |
| Profiles | `src/security_coach/dynamic/profiles.py` |
| Probe registry | `src/security_coach/dynamic/registry.py` |
| HTTP transport | `src/security_coach/probes/http.py` (`probe_url`, `scoped_request`) |
| Checks (40) | `src/security_coach/checks/*.py` |
| CLI entry | `security-coach assess-url` / `assess` |

## Profiles

| Profile | Behavior |
|---------|----------|
| `quick` | Transport, core headers, cookies, limited exposure (13 probes) |
| `standard` | Quick + CORS/recon/config + gated API set (31 probes) |
| `comprehensive` | All 40 dynamic probes (auth still gated). **Not a penetration test.** |

```bash
security-coach assess-url https://example.com --profile quick
security-coach assess-url https://example.com --profile standard
security-coach assess-url https://example.com --profile comprehensive
security-coach assess-url https://example.com --allow-api-probes
security-coach assess-url https://example.com --api-base https://api.example.com
```

## Rules

- All probes use `probe_url` / `scoped_request` (IP pin + redirect re-scope).
- One probe exception → `ERROR` finding; assessment continues.
- API probes require `--allow-api-probes` or `--api-base`.
- Mapping confidence (DIRECT/PARTIAL/INDIRECT/UNSUPPORTED) gates catalog PASS via Phase 1 evaluation policy.
- Request budget + assessment concurrency limits apply.
