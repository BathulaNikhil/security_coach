# WSTG / checklist mapping audit (Phase 0.5)

Source: `data/check-map.json` v3 — reconciled with specialist audit ([mapping audit](9444a892-3059-4718-a1a1-3a1276d58dcb)).

Mappings were **not removed**. Over-claims were **downgraded** so they cannot auto-Pass catalog rows.

## Confidence counts (40 probes)

| Confidence | Count | Meaning |
|------------|------:|---------|
| DIRECT | *(see `catalog validate`)* | Probe evidence can support auto catalog Pass when green |
| PARTIAL | *(see validate)* | Useful signal; Manual confirmation required |
| INDIRECT | *(see validate)* | Weak/indirect link; Manual confirmation required |
| UNSUPPORTED | *(see validate)* | Retained map for coaching context only — never auto-Pass |

Run live counts:

```bash
security-coach catalog validate
```

## Weakest mappings (kept; confidence lowered)

| Probe | Mapped control | Confidence | Limitation |
|-------|----------------|------------|------------|
| `config.security_txt` | WSTG-INFO-02 | UNSUPPORTED | File presence ≠ fingerprint chapter |
| `auth.login_success` | WSTG-ATHN-06 / #4 | UNSUPPORTED | Test-login helper ≠ browser auth suite |
| `recon.well_known_openid` | WSTG-ATHN-13 | UNSUPPORTED | Discovery ≠ full OIDC RP test |
| `api.content_type_enforce` | WSTG-APIT-01 | INDIRECT | Sample POST Content-Type only |
| `api.https_only` | WSTG-APIT-01 | INDIRECT | Scheme check only |
| `headers.cache_control` | WSTG-ATHN-05 | INDIRECT | Public sample ≠ browser-cache suite |
| `auth.lockout_policy_safe` | WSTG-ATHN-02 | INDIRECT | Bounded test-account probe |
| `headers.coop` / `headers.corp` | WSTG-CLNT-16 | INDIRECT | Presence ≠ XS-Leaks suite |
| `transport.hsts` | WSTG-CRYP-01 | PARTIAL | HSTS ≠ full weak-crypto chapter |

## Remediation

All **40** probes have remediation entries (`missing_remediation_count: 0`). The audit note about 16 gaps is **obsolete** after Phase 0.5 fill.

## Honest automation vs 206

- Checklist with ≥1 map: **14** (56 manual-only)
- WSTG with ≥1 map: **32** (104 manual-only)
- Static check-map entries: **0**
