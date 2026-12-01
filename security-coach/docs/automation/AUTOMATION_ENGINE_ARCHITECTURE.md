# Automation Engine Architecture — Phase 12.2 / 13

Generated: 2026-12-01T14:30:00Z

## Goals

Extend existing assessment services with a Feasibility Registry and planner. Prefer reuse of `checks/*`, `static/analyzers/*`, `services/assessment.py`, and `result_policy.py`.

Phase 13 deepens `dynamic_http_tls` evaluators (`eval_policy.py`) for HSTS/CSP/referrer/permissions/COOP/CORP/COEP/cache/cookies and richer TLS negotiation evidence — still one safety-aware transport (`probes/http.py`).

## Shared model

```
automation-feasibility.json (feasibility ≠ honesty)
        │
        ▼
Planner → Prerequisite Resolver → Safe Execution Policy
        │
        ▼
Engine family → Evidence Collector/Validator → Result Policy → Coverage Intelligence
```

## Current vs proposed engines

| Engine ID | Status | Reuses / notes |
|-----------|--------|----------------|
| dynamic_http_tls | **exists** | headers, transport, tls_cert, cookies, recon, exposure, methods |
| auth_session | **exists (gated)** | auth_session.py + allow_authenticated |
| multi_role_authz | **partial** | authz.py; needs role matrix UX |
| api_schema | **partial** | api.py probes; OpenAPI runner planned |
| browser_automation | **proposed** | CSRF/DOM/MFA — opt-in only |
| static_taint | **exists** | language analyzers + dataflow |
| config_deploy | **exists** | config_hygiene, dependency_* |
| crypto_secrets | **exists** | secrets analyzer + TLS observations |
| workflow_business | **proposed** | requires workflow_spec |
| ops_logging | **proposed/partial** | config inspection ≠ ops effectiveness |

## Evidence flow

Probe/static finding → sanitize/redact → validate_finding_status → control evaluator → honesty/coverage.

SPA soft-404 and mapping confidence (DIRECT/PARTIAL/INDIRECT) unchanged.

## Mapping form

`control_id → proposed_engine → test_scenario → prerequisites → evidence_requirements → result_policy`

See per-control fields in `automation-feasibility.json`.

## Prerequisite registry

### `repository_access`

- Controls depending: 33
- Example IDs: `checklist.15`, `checklist.28`, `checklist.29`, `checklist.31`, `checklist.32`, `checklist.35`, `checklist.37`, `checklist.38`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `source_repository_or_safe_fixture_env`

- Controls depending: 31
- Example IDs: `checklist.20`, `checklist.21`, `checklist.22`, `checklist.23`, `checklist.53`, `wstg.WSTG-CLNT-12`, `wstg.WSTG-CLNT-17`, `wstg.WSTG-INJT-01`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `allow_authenticated`

- Controls depending: 27
- Example IDs: `checklist.24`, `checklist.25`, `checklist.26`, `checklist.30`, `checklist.33`, `wstg.WSTG-ATHN-01`, `wstg.WSTG-ATHN-03`, `wstg.WSTG-ATHN-04`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `authorized_test_credentials`

- Controls depending: 23
- Example IDs: `checklist.24`, `checklist.25`, `checklist.26`, `checklist.30`, `checklist.33`, `wstg.WSTG-ATHN-01`, `wstg.WSTG-ATHN-03`, `wstg.WSTG-ATHN-04`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `browser_env`

- Controls depending: 18
- Example IDs: `checklist.55`, `wstg.WSTG-ATHN-10`, `wstg.WSTG-ATHN-11`, `wstg.WSTG-ATHN-12`, `wstg.WSTG-CLNT-02`, `wstg.WSTG-CLNT-03`, `wstg.WSTG-CLNT-04`, `wstg.WSTG-CLNT-05`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `authorized_roles`

- Controls depending: 11
- Example IDs: `wstg.WSTG-BUSL-01`, `wstg.WSTG-BUSL-02`, `wstg.WSTG-BUSL-03`, `wstg.WSTG-BUSL-04`, `wstg.WSTG-BUSL-05`, `wstg.WSTG-BUSL-06`, `wstg.WSTG-BUSL-07`, `wstg.WSTG-BUSL-08`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `non_prod_environment`

- Controls depending: 11
- Example IDs: `wstg.WSTG-BUSL-01`, `wstg.WSTG-BUSL-02`, `wstg.WSTG-BUSL-03`, `wstg.WSTG-BUSL-04`, `wstg.WSTG-BUSL-05`, `wstg.WSTG-BUSL-06`, `wstg.WSTG-BUSL-07`, `wstg.WSTG-BUSL-08`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `synthetic_test_data`

- Controls depending: 11
- Example IDs: `wstg.WSTG-BUSL-01`, `wstg.WSTG-BUSL-02`, `wstg.WSTG-BUSL-03`, `wstg.WSTG-BUSL-04`, `wstg.WSTG-BUSL-05`, `wstg.WSTG-BUSL-06`, `wstg.WSTG-BUSL-07`, `wstg.WSTG-BUSL-08`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `workflow_spec`

- Controls depending: 11
- Example IDs: `wstg.WSTG-BUSL-01`, `wstg.WSTG-BUSL-02`, `wstg.WSTG-BUSL-03`, `wstg.WSTG-BUSL-04`, `wstg.WSTG-BUSL-05`, `wstg.WSTG-BUSL-06`, `wstg.WSTG-BUSL-07`, `wstg.WSTG-BUSL-08`…
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `optional_deploy_config`

- Controls depending: 7
- Example IDs: `wstg.WSTG-CONF-01`, `wstg.WSTG-CONF-02`, `wstg.WSTG-CONF-07`, `wstg.WSTG-CONF-08`, `wstg.WSTG-CONF-09`, `wstg.WSTG-CONF-11`, `wstg.WSTG-CONF-13`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `allow_api_probes`

- Controls depending: 6
- Example IDs: `wstg.WSTG-APIT-02`, `wstg.WSTG-APIT-03`, `wstg.WSTG-APIT-04`, `wstg.WSTG-APIT-09`, `wstg.WSTG-APIT-10`, `wstg.WSTG-APIT-99`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `api_base_url`

- Controls depending: 6
- Example IDs: `wstg.WSTG-APIT-02`, `wstg.WSTG-APIT-03`, `wstg.WSTG-APIT-04`, `wstg.WSTG-APIT-09`, `wstg.WSTG-APIT-10`, `wstg.WSTG-APIT-99`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `openapi_or_route_inventory`

- Controls depending: 6
- Example IDs: `wstg.WSTG-APIT-02`, `wstg.WSTG-APIT-03`, `wstg.WSTG-APIT-04`, `wstg.WSTG-APIT-09`, `wstg.WSTG-APIT-10`, `wstg.WSTG-APIT-99`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `optional_authenticated_session`

- Controls depending: 5
- Example IDs: `wstg.WSTG-CLNT-03`, `wstg.WSTG-CLNT-04`, `wstg.WSTG-CLNT-06`, `wstg.WSTG-CLNT-14`, `wstg.WSTG-CLNT-15`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `authorized_test_accounts`

- Controls depending: 4
- Example IDs: `checklist.55`, `wstg.WSTG-ATHN-10`, `wstg.WSTG-ATHN-11`, `wstg.WSTG-ATHN-12`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `idp_or_mfa_test_config`

- Controls depending: 4
- Example IDs: `checklist.55`, `wstg.WSTG-ATHN-10`, `wstg.WSTG-ATHN-11`, `wstg.WSTG-ATHN-12`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `https_target`

- Controls depending: 3
- Example IDs: `checklist.48`, `wstg.WSTG-CONF-06`, `wstg.WSTG-CRYP-01`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `authorized_login_endpoint`

- Controls depending: 2
- Example IDs: `checklist.56`, `wstg.WSTG-IDNT-04`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `document_response_headers`

- Controls depending: 2
- Example IDs: `wstg.WSTG-CLNT-08`, `wstg.WSTG-CONF-12`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `optional_api_base`

- Controls depending: 2
- Example IDs: `checklist.48`, `wstg.WSTG-CRYP-03`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `owned_resource_ids`

- Controls depending: 2
- Example IDs: `wstg.WSTG-ATHZ-01`, `wstg.WSTG-ATHZ-05`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `reachable_origin`

- Controls depending: 2
- Example IDs: `checklist.27`, `wstg.WSTG-CLNT-07`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `role_a_credentials`

- Controls depending: 2
- Example IDs: `wstg.WSTG-ATHZ-01`, `wstg.WSTG-ATHZ-05`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `role_b_or_admin_credentials`

- Controls depending: 2
- Example IDs: `wstg.WSTG-ATHZ-01`, `wstg.WSTG-ATHZ-05`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `candidate_cacheable_paths`

- Controls depending: 1
- Example IDs: `wstg.WSTG-CONF-14`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `credentials_for_session_cookies`

- Controls depending: 1
- Example IDs: `checklist.68`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `document_html_response`

- Controls depending: 1
- Example IDs: `wstg.WSTG-CONF-10`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `http_document_response_sample`

- Controls depending: 1
- Example IDs: `checklist.46`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `https_for_secure_checks`

- Controls depending: 1
- Example IDs: `wstg.WSTG-SESS-02`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `https_page_sample`

- Controls depending: 1
- Example IDs: `wstg.WSTG-CRYP-03`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `https_preferred`

- Controls depending: 1
- Example IDs: `checklist.47`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `login_credentials_for_set_cookie`

- Controls depending: 1
- Example IDs: `checklist.47`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `login_yielding_set_cookie`

- Controls depending: 1
- Example IDs: `wstg.WSTG-SESS-02`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `manual_xs_leak_test_plan`

- Controls depending: 1
- Example IDs: `wstg.WSTG-CLNT-16`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `optional_api_base_or_cors_path`

- Controls depending: 1
- Example IDs: `checklist.27`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `optional_api_cors_path`

- Controls depending: 1
- Example IDs: `wstg.WSTG-CLNT-07`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `outbound_tls_to_origin`

- Controls depending: 1
- Example IDs: `wstg.WSTG-CRYP-01`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `protected_url`

- Controls depending: 1
- Example IDs: `wstg.WSTG-ATHN-05`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `safe_header_allowlist`

- Controls depending: 1
- Example IDs: `wstg.WSTG-CONF-14`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo

### `source_or_bundle_for_web_storage`

- Controls depending: 1
- Example IDs: `checklist.68`
- Missing → **BLOCKED** or MANUAL — never PASS
- Supply via gated CLI flags / local test config — never production passwords in repo


## Non-goals

- No second assessment core
- No honesty promotion from planned engines
- No weakening SSRF/auth gates
