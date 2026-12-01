# Phase 10.1 — SPA soft-404 detection accuracy

**Date:** 2026-12-01  
**Scope:** Product defect in `recon.sensitive_paths` (false positive on client-router soft-404)  
**Tests:** SPA regression suite (`tests/unit/test_sensitive_paths_spa.py`)

## Problem

Some sites return HTTP **200** with the same HTML application shell for unknown routes (including `/admin`, `/administrator`, `/wp-admin/`). Status-only probes treated those responses as exposed admin surfaces — a **false positive**.

## Evidence pattern (generic)

When soft-404 is present, probes typically observe:

- status **200**
- `text/html` content type
- **identical** (or near-identical) body fingerprints across `/`, a nonsense canary path, and admin-like paths
- **no** product-specific admin UI markers (e.g. WordPress/wp-login, phpMyAdmin)

Conclusion: client-router / SPA fallback, **not** a live admin panel.

## Product fix

`SensitivePathCheck` (`checks/recon.py`) now:

1. Builds SPA baseline fingerprints from `/` + canary path.
2. Classifies admin-like 200 HTML matching baseline as `spa_soft_404` → **PASS** (with evidence).
3. Requires admin UI markers (or non-HTML secret/VCS hits) for **FAIL**.
4. Uses **MANUAL** when HTML 200 differs from baseline without clear admin markers.

## Operator guidance (any authorized target)

1. Prefer edge **404** for unknown admin paths when the app is a SPA.
2. Treat header gaps (HSTS, CSP, Referrer-Policy, etc.) separately from path exposure.
3. Do not treat INFO fingerprint disclosure as a CVE claim.
4. Authz/session checks need authorized test accounts; status-only 200/404 is not authorization proof (see Phase 10.2).

## Coverage limitations

- Unauthenticated dynamic probes alone do not close most of the 206 catalog.
- BLOCKED auth/API probes require explicit operator flags and credentials.
- This document describes detection behavior — not a claim that any specific site is secured.
