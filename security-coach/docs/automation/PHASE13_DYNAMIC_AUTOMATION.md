# Phase 13 — Dynamic Security Automation Engine

**Status:** COMPLETE_WITH_LIMITATIONS  
**Package:** 0.8.0  
**Date:** 2026-12-01

## Goal

Deepen reliable, non-destructive dynamic checks for HTTP security configuration, TLS evidence, reconnaissance accuracy, sensitive-path exposure, cookies, and error disclosure — without weakening scope/SSRF/redirect safety or SPA soft-404 correctness.

## Honesty baseline

| Classification | Pre-Phase 13 | Post-Phase 13 |
|---|---:|---:|
| AUTOMATED | 24 | **25** |
| PARTIAL | 26 | **25** |
| MANUAL | 154 | 154 |
| UNSUPPORTED | 2 | 2 |
| Total | 206 | 206 |

**Promoted:** `wstg.WSTG-CONF-06` (HSTS) → AUTOMATED after directive-level HSTS validation (`max-age` threshold, `includeSubDomains` / `preload` coherency).

Classifications were **not** changed merely because tests were added. COOP/CORP remain INDIRECT for `WSTG-CLNT-16`. Full cipher/protocol matrix for weak-TLS remains incomplete.

## What changed

### HTTP / headers

- `evaluate_hsts` — missing / malformed / weak / purposeful directives.
- `evaluate_referrer_policy`, `evaluate_permissions_policy`, `evaluate_coop`, `evaluate_corp`, `evaluate_coep`, `evaluate_cache_control`.
- New probe `headers.coep` (missing → **N/A**, not Fail).
- Header checks record verdict + sanitized raw/notes (not presence-only for referrer/permissions/COOP/CORP).

### TLS

- `transport.tls_cert` records negotiated version/cipher, SAN DNS, validity window, and explicit `tested` / `not_tested` lists.
- Hostname/chain failures via `SSLCertVerificationError` → Fail.
- Does **not** claim complete TLS posture from a single successful handshake.

### Recon / exposure

- Bounded path catalog expanded (still fixed list; no crawling).
- Fingerprints carry confidence + supporting tokens; weak banners do not claim framework versions.
- SPA soft-404 baseline (`/` + canary) preserved for admin-like paths.

### Cookies / errors

- Cookie evaluation distinguishes session / preference / unknown; `__Host-` / `__Secure-` prefix rules; **no cookie values** in evidence.
- Stack-trace / path / DB error markers expanded; bodies still truncated/redacted.

## Safety preserved

- Single shared `probe_url` / pinned transport (no second HTTP client).
- Authorization, private-IP/metadata blocks, redirect revalidation, timeouts, max body size unchanged.
- No brute-force, destructive methods, or unbounded wordlists.

## Limitations (honest)

- HSTS preload **list membership** not verified.
- TLS: negotiated properties only — no full protocol/cipher enumeration.
- Cache-Control on public `/` ≠ authenticated browser-cache proof (`WSTG-ATHN-05` remains INDIRECT).
- COOP/CORP/COEP ≠ XS-Leak suite (`WSTG-CLNT-16` PARTIAL).
- Error disclosure is a single benign 404 sample.
- Authenticated cookie/session behavior still needs credentials.

## Tests

- `tests/unit/test_phase13_dynamic_automation.py`
- Existing SPA soft-404 regressions retained (`test_sensitive_paths_spa.py`).

## CLI / MCP

No new commands. Existing assessment profiles (`quick` / `standard` / `comprehensive`) invoke deepened probes; `headers.coep` included in **standard**+.
