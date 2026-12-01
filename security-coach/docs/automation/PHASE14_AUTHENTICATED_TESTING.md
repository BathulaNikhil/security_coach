# Phase 14 — Authenticated Security Testing Engine

**Status:** COMPLETE_WITH_LIMITATIONS  
**Package:** 0.8.0  
**Date:** 2026-12-01

## Baseline (measured)

| Classification | Pre-Phase 14 | Post-Phase 14 |
|---|---:|---:|
| AUTOMATED | 25 | **25** |
| PARTIAL | 25 | **28** |
| MANUAL | 154 | **151** |
| UNSUPPORTED | 2 | 2 |

Probes: **45** (was 41).

## Control → scenario matrix (implemented)

| Control | Probe / scenario | Outcome honesty |
|---|---|---|
| `wstg.WSTG-ATHN-01` | `auth.failed_login_once` | PARTIAL |
| `wstg.WSTG-ATHN-04` | `auth.error_disclosure` | PARTIAL |
| `wstg.WSTG-ATHN-05` | `auth.cache_headers_authed` | PARTIAL (existing) |
| `wstg.WSTG-ATHN-06` | `auth.login_success` | UNSUPPORTED mapping (prerequisite only) |
| `wstg.WSTG-SESS-01` | `sess.session_rotation` | PARTIAL |
| `wstg.WSTG-SESS-02` | `sess.cookie_flags_authed` / `cookies.flags` | AUTOMATED |
| `wstg.WSTG-SESS-06` | `sess.logout_invalidates` | AUTOMATED |
| `wstg.WSTG-ATHZ-02` | `authz.unauth_protected` | PARTIAL |
| `wstg.WSTG-ATHZ-03` | `authz.vertical_admin` | PARTIAL |
| `wstg.WSTG-ATHZ-04` | `authz.horizontal_idor`, `authz.tenant_isolation` | PARTIAL |

## Gates

Authenticated modules require **all** of:

1. `--allow-authenticated` / `allow_authenticated=true`
2. `--confirm-test-accounts` or `authorized_test_accounts: true`
3. Credentials and/or role identities (except unauth-protected URL check)

Missing prerequisites → **BLOCKED** (never PASS).

## Safety

- Reuses `scoped_request` / `probe_url` (IP pin, SSRF, redirect revalidation).
- Secrets never written to SQLite evidence; cookie values stored as fingerprints in reports.
- Exactly one wrong-password attempt for failed-login / disclosure (lockout probe still separately gated).
- Synthetic/test identities only; no password guessing or MFA bypass.

## CLI / MCP

- `security-coach auth-prereq ...` — non-secret readiness report
- `security-coach assess ... --confirm-test-accounts --identities-json ...`
- MCP: `security_coach_auth_prerequisites`, `confirm_test_accounts` on `security_coach_assess_url`

See also: `AUTHENTICATED_TEST_CONFIGURATION.md`, `MULTI_ROLE_AUTHORIZATION.md`, `TENANT_ISOLATION_TESTING.md`, `AUTHENTICATED_EVIDENCE_REFERENCE.md`.
