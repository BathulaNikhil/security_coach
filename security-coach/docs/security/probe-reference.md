# Probe reference (dynamic, 40)

Generate live metadata:

```python
from security_coach.dynamic import list_probes
for p in list_probes():
    print(p.probe_id, p.category, p.mapping_confidence, p.control_ids)
```

## Categories

transport · tls · headers · cookies · cors · authentication · authorization · session · api · recon · exposure · browser · configuration

## Profiles

| Probe ID | quick | standard | comprehensive |
|----------|:-----:|:--------:|:-------------:|
| transport.* | ✓ | ✓ | ✓ |
| core headers.* / cookies.flags | ✓ | ✓ | ✓ |
| recon.metafiles / exposure.env / server_header | ✓ | ✓ | ✓ |
| CORS / recon / config / crypt / errh | | ✓ | ✓ |
| api.* (still gated) | | ✓ | ✓ |
| auth.* / sess.* / authz.* | | | ✓ |

Exact ID lists: `dynamic/profiles.py`.

## Confidence (check-map v3)

- **DIRECT (22)** — may PASS with sufficient evidence  
- **PARTIAL (9)** — no independent catalog PASS without policy  
- **INDIRECT (6)** — never independent PASS  
- **UNSUPPORTED (3)** — never PASS/FAIL for mapped control  

See `docs/security/mapping-audit.md` and `docs/security/evidence-policy.md`.
