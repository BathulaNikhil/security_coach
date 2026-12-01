# Phase 12 — Automation Feasibility Audit (12.2 complete)

Package: **security-coach 0.8.0**  
Generated: 2026-12-01T09:22:54Z

## Executive summary

Phase 12.2 completes individual domain audits for all controls beyond the 16 transport-preserved IDs. Live honesty remains **AUTOMATED 24 / PARTIAL 26 / MANUAL 154 / UNSUPPORTED 2** (unchanged).

Feasibility: FULLY=29, CRED=27, CONFIG=28, PARTIAL=113, HUMAN=7, UNSUP=2.

Transport decisions preserved: **16**. Newly domain-audited: **190**.

## Catalog reconciliation

| Item | Result |
|------|--------|
| Total catalog controls | 206 |
| Transport audit preserved | 16 |
| Phase 12.2 domain-audited | 190 |
| Remaining unaudited | 0 |
| Duplicate IDs | 0 |
| Unknown IDs | 0 |

## Feasibility distribution

| Feasibility | Count |
|-------------|------:|
| FULLY_AUTOMATABLE | 29 |
| AUTOMATABLE_WITH_CREDENTIALS | 27 |
| AUTOMATABLE_WITH_CONFIGURATION | 28 |
| PARTIALLY_AUTOMATABLE | 113 |
| HUMAN_JUDGMENT_REQUIRED | 7 |
| UNSUPPORTED | 2 |

## Domain-wise findings

- **ops_api_cicd**: 33 controls
- **injection**: 31 controls
- **implemented_partial**: 22 controls
- **authentication**: 21 controls
- **transport**: 16 controls
- **browser_client**: 14 controls
- **implemented**: 13 controls
- **recon_exposure**: 11 controls
- **business_logic**: 11 controls
- **configuration**: 8 controls
- **session**: 8 controls
- **api**: 6 controls
- **wasm**: 6 controls
- **unsupported**: 2 controls
- **authorization**: 2 controls
- **cryptography**: 2 controls

## Existing implementation reuse

Reuse dynamic checks, static analyzers, gated auth/API modules, result policy, SPA calibration.

## Gaps

- Browser automation engine not implemented
- Full OpenAPI runner beyond gated API probes
- Workflow_spec business engine
- TLS handshake/cipher depth beyond cert/scheme

## False-positive / false-negative risks

- SPA soft-404, header presence≠effectiveness, static≠exploit, missing secrets≠none

## Human-dependent controls

See `HUMAN_VERIFICATION_CATALOG.md` (7 HUMAN_JUDGMENT_REQUIRED).

## Complete 206-control audit table

| Control ID | Title | Current | Feasibility | Domain | Engine | Priority |
|------------|-------|---------|-------------|--------|--------|----------|
| `checklist.1` | Exposed DB credentials | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `checklist.10` | Exposed prod debug tools | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `checklist.11` | Logs leak secrets | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `checklist.12` | Verbose prod errors | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `checklist.13` | Secrets in git | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `checklist.14` | Secrets in JS | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `checklist.15` | Client-only security | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.16` | Input validation | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `checklist.17` | SQL injection | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `checklist.18` | NoSQL injection | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `checklist.19` | XSS | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `checklist.2` | Public .env files | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `checklist.20` | CSRF | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `checklist.21` | Insecure file uploads | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `checklist.22` | Path traversal | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `checklist.23` | SSRF | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `checklist.24` | Broken password reset | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `checklist.25` | Weak session mgmt | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `checklist.26` | JWT secrets | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `checklist.27` | Permissive CORS | AUTOMATED | AUTOMATABLE_WITH_CONFIGURATION | transport | `api_schema` | 1 |
| `checklist.28` | Rate limits | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.29` | Exposed environments | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.3` | Hardcoded secrets | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `checklist.30` | Default credentials | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `checklist.31` | Unsigned webhooks | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.32` | FE payment checks | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.33` | IDOR / BOLA | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `checklist.34` | APIs + user input | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `checklist.35` | Exposed logs | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.36` | Exposed source maps | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `checklist.37` | Vulnerable dependencies | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.38` | Malicious packages | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.39` | Prompt injection | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.4` | Weak auth | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `checklist.40` | Unpermissioned AI access | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.41` | Excessive DB permissions | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.42` | Missing audit logs | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.43` | No security monitoring | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.44` | No backups/restore | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.45` | Exposed internal dashboards | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.46` | Missing security headers | AUTOMATED | FULLY_AUTOMATABLE | transport | `dynamic_http_tls` | 1 |
| `checklist.47` | Insecure cookie settings | AUTOMATED | AUTOMATABLE_WITH_CREDENTIALS | transport | `auth_session` | 1 |
| `checklist.48` | Unencrypted data | AUTOMATED | PARTIALLY_AUTOMATABLE | transport | `dynamic_http_tls` | 2 |
| `checklist.49` | Poor tenant isolation | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.5` | Missing authz check | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `checklist.50` | Unreviewed code | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.51` | Mass assignment | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.52` | Command injection | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `checklist.53` | Insecure deserialisation | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `checklist.54` | Misconfigured OAuth | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.55` | No MFA | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | authentication | `browser_automation` | 2 |
| `checklist.56` | Account enumeration | MANUAL | PARTIALLY_AUTOMATABLE | authentication | `auth_session` | 2 |
| `checklist.57` | Business logic abuse | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.58` | Race conditions | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.59` | Webhook replay | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.6` | Cross user access | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `checklist.60` | Insecure CI/CD | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.61` | Untrusted build actions | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.62` | Unpinned build dependencies | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.63` | Checks fail open | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.64` | Missing timeouts | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.65` | Sensitive info leak | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `checklist.66` | Invalid AI output | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.67` | Excessive AI permissions | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.68` | Sensitive browser storage | AUTOMATED | PARTIALLY_AUTOMATABLE | transport | `auth_session` | 2 |
| `checklist.69` | Open redirects | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.7` | Open DB permissions | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.70` | Unsecured endpoints | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.8` | Cloud service misconfig | MANUAL | PARTIALLY_AUTOMATABLE | ops_api_cicd | `config_deploy` | 2 |
| `checklist.9` | Unprotected admin route | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `wstg.WSTG-APIT-01` | API recon | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-APIT-02` | BOLA | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | api | `api_schema` | 2 |
| `wstg.WSTG-APIT-03` | Excessive data exposure | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | api | `api_schema` | 2 |
| `wstg.WSTG-APIT-04` | BFLA | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | api | `api_schema` | 2 |
| `wstg.WSTG-APIT-05` | API authentication | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-APIT-06` | Rate limiting | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-APIT-07` | API mass assignment | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-APIT-09` | Inbound webhooks | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | api | `api_schema` | 2 |
| `wstg.WSTG-APIT-10` | gRPC | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | api | `api_schema` | 2 |
| `wstg.WSTG-APIT-99` | GraphQL | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | api | `api_schema` | 2 |
| `wstg.WSTG-ATHN-01` | Default credentials | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-ATHN-02` | Lockout mechanism | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-ATHN-03` | Bypass authentication | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-ATHN-04` | Remember password | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-ATHN-05` | Browser cache weaknesses | PARTIAL | PARTIALLY_AUTOMATABLE | transport | `auth_session` | 2 |
| `wstg.WSTG-ATHN-06` | Weak auth methods | UNSUPPORTED | UNSUPPORTED | unsupported | `none` | 3 |
| `wstg.WSTG-ATHN-07` | Security questions | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-ATHN-08` | Password reset | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-ATHN-09` | Alt channel weaker auth | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-ATHN-10` | MFA | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | authentication | `browser_automation` | 2 |
| `wstg.WSTG-ATHN-11` | SAML | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | authentication | `browser_automation` | 2 |
| `wstg.WSTG-ATHN-12` | Passkeys/WebAuthn | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | authentication | `browser_automation` | 2 |
| `wstg.WSTG-ATHN-13` | OIDC RP | UNSUPPORTED | UNSUPPORTED | unsupported | `none` | 3 |
| `wstg.WSTG-ATHZ-01` | Path traversal | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authorization | `multi_role_authz` | 2 |
| `wstg.WSTG-ATHZ-02` | Bypass authz schema | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-ATHZ-03` | Privilege escalation | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-ATHZ-04` | IDOR | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-ATHZ-05` | OAuth weaknesses | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authorization | `multi_role_authz` | 2 |
| `wstg.WSTG-BUSL-01` | Business logic validation | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-02` | Forge requests | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-03` | Integrity checks | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-04` | Process timing | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-05` | Function use limits | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-06` | Circumvent workflows | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-07` | Misuse defenses | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-08` | Unexpected file types | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-09` | Malicious uploads | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-10` | Payment functionality | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-BUSL-11` | Denial of inventory | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | business_logic | `workflow_business` | 3 |
| `wstg.WSTG-CLNT-01` | DOM XSS | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-CLNT-02` | JavaScript execution | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-03` | HTML injection | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-04` | Client URL redirect | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-05` | CSS injection | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-06` | Client resource manip | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-07` | CORS | AUTOMATED | AUTOMATABLE_WITH_CONFIGURATION | transport | `api_schema` | 1 |
| `wstg.WSTG-CLNT-08` | Clickjacking | AUTOMATED | PARTIALLY_AUTOMATABLE | transport | `dynamic_http_tls` | 1 |
| `wstg.WSTG-CLNT-09` | WebSockets | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-10` | Web Messaging | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-11` | Browser storage | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-12` | XSSI | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-CLNT-13` | Reverse tabnabbing | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-14` | Client template injection | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-15` | DOM clobbering | MANUAL | AUTOMATABLE_WITH_CONFIGURATION | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-16` | Cross-site leaks | PARTIAL | HUMAN_JUDGMENT_REQUIRED | transport | `none` | 3 |
| `wstg.WSTG-CLNT-17` | Client path traversal | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-CLNT-18` | Service workers | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-19` | DNS rebinding | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CLNT-20` | SSE | MANUAL | PARTIALLY_AUTOMATABLE | browser_client | `browser_automation` | 2 |
| `wstg.WSTG-CONF-01` | Network infra config | MANUAL | PARTIALLY_AUTOMATABLE | configuration | `config_deploy` | 2 |
| `wstg.WSTG-CONF-02` | App platform config | MANUAL | PARTIALLY_AUTOMATABLE | configuration | `config_deploy` | 2 |
| `wstg.WSTG-CONF-03` | Backup/unreferenced files | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `wstg.WSTG-CONF-04` | Admin interfaces | MANUAL | FULLY_AUTOMATABLE | configuration | `dynamic_http_tls` | 1 |
| `wstg.WSTG-CONF-05` | HTTP methods | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `wstg.WSTG-CONF-06` | HSTS | PARTIAL | FULLY_AUTOMATABLE | transport | `dynamic_http_tls` | 1 |
| `wstg.WSTG-CONF-07` | File permissions | MANUAL | PARTIALLY_AUTOMATABLE | configuration | `config_deploy` | 2 |
| `wstg.WSTG-CONF-08` | Subdomain takeover | MANUAL | PARTIALLY_AUTOMATABLE | configuration | `config_deploy` | 2 |
| `wstg.WSTG-CONF-09` | Cloud storage | MANUAL | PARTIALLY_AUTOMATABLE | configuration | `config_deploy` | 2 |
| `wstg.WSTG-CONF-10` | CSP | AUTOMATED | FULLY_AUTOMATABLE | transport | `dynamic_http_tls` | 1 |
| `wstg.WSTG-CONF-11` | Path confusion | MANUAL | PARTIALLY_AUTOMATABLE | configuration | `config_deploy` | 2 |
| `wstg.WSTG-CONF-12` | Browser security controls | AUTOMATED | FULLY_AUTOMATABLE | transport | `dynamic_http_tls` | 1 |
| `wstg.WSTG-CONF-13` | Feature flag bypass | MANUAL | PARTIALLY_AUTOMATABLE | configuration | `config_deploy` | 2 |
| `wstg.WSTG-CONF-14` | Web cache poisoning | MANUAL | PARTIALLY_AUTOMATABLE | transport | `dynamic_http_tls` | 3 |
| `wstg.WSTG-CRYP-01` | Weak TLS | AUTOMATED | PARTIALLY_AUTOMATABLE | transport | `dynamic_http_tls` | 1 |
| `wstg.WSTG-CRYP-02` | Padding oracle | MANUAL | PARTIALLY_AUTOMATABLE | cryptography | `crypto_secrets` | 2 |
| `wstg.WSTG-CRYP-03` | Sensitive on cleartext | PARTIAL | PARTIALLY_AUTOMATABLE | transport | `dynamic_http_tls` | 2 |
| `wstg.WSTG-CRYP-04` | Weak crypto primitives | MANUAL | PARTIALLY_AUTOMATABLE | cryptography | `crypto_secrets` | 2 |
| `wstg.WSTG-ERRH-01` | Improper error handling | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `wstg.WSTG-IDNT-01` | Role definitions | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-IDNT-02` | Registration | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-IDNT-03` | Account provisioning | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-IDNT-04` | Account enumeration | MANUAL | PARTIALLY_AUTOMATABLE | authentication | `auth_session` | 2 |
| `wstg.WSTG-IDNT-05` | Email verification | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | authentication | `auth_session` | 2 |
| `wstg.WSTG-INFO-01` | Search engine recon | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `wstg.WSTG-INFO-02` | Fingerprint web server | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `wstg.WSTG-INFO-03` | Metafiles leakage | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-INFO-04` | Attack surface ID | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `wstg.WSTG-INFO-05` | Page content leakage | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `wstg.WSTG-INFO-06` | Entry points | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `wstg.WSTG-INFO-07` | Map execution paths | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `wstg.WSTG-INFO-08` | Fingerprint framework | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-INFO-09` | Map architecture | MANUAL | FULLY_AUTOMATABLE | recon_exposure | `dynamic_http_tls` | 1 |
| `wstg.WSTG-INJT-01` | Reflected XSS | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-02` | Stored XSS | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-03` | HPP | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-04` | SQL injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-05` | LDAP injection | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-INJT-06` | XML injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-07` | SSI injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-08` | XPath injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-09` | IMAP/SMTP injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-10` | Code injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-11` | Command injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-12` | Format string | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-INJT-13` | Incubated vulnerability | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-14` | HTTP response splitting | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-15` | HTTP request smuggling | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-16` | Host header injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-17` | SSTI | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-18` | SSRF | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-19` | Mass assignment | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-INJT-20` | CSV injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-21` | Prototype pollution | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-22` | Insecure deserialization | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-23` | Open redirect | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-24` | Unicode normalization | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-25` | JSON parser differentials | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-26` | Doc rendering injection | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-INJT-27` | ReDoS | MANUAL | PARTIALLY_AUTOMATABLE | injection | `static_taint` | 2 |
| `wstg.WSTG-SESS-01` | Session schema | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-SESS-02` | Cookie attributes | AUTOMATED | AUTOMATABLE_WITH_CREDENTIALS | transport | `auth_session` | 1 |
| `wstg.WSTG-SESS-03` | Session fixation | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-SESS-04` | Exposed session vars | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-SESS-05` | CSRF | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-SESS-06` | Logout | AUTOMATED | FULLY_AUTOMATABLE | implemented | `existing_mapped` | 1 |
| `wstg.WSTG-SESS-07` | Session timeout | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-SESS-08` | Session puzzling | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-SESS-09` | Session hijacking | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-SESS-10` | JWT | PARTIAL | PARTIALLY_AUTOMATABLE | implemented_partial | `existing_mapped` | 2 |
| `wstg.WSTG-SESS-11` | Concurrent sessions | MANUAL | AUTOMATABLE_WITH_CREDENTIALS | session | `auth_session` | 2 |
| `wstg.WSTG-WASM-01` | WebAssembly 1 | MANUAL | HUMAN_JUDGMENT_REQUIRED | wasm | `none` | 3 |
| `wstg.WSTG-WASM-02` | WebAssembly 2 | MANUAL | HUMAN_JUDGMENT_REQUIRED | wasm | `none` | 3 |
| `wstg.WSTG-WASM-03` | WebAssembly 3 | MANUAL | HUMAN_JUDGMENT_REQUIRED | wasm | `none` | 3 |
| `wstg.WSTG-WASM-04` | WebAssembly 4 | MANUAL | HUMAN_JUDGMENT_REQUIRED | wasm | `none` | 3 |
| `wstg.WSTG-WASM-05` | WebAssembly 5 | MANUAL | HUMAN_JUDGMENT_REQUIRED | wasm | `none` | 3 |
| `wstg.WSTG-WASM-06` | WebAssembly 6 | MANUAL | HUMAN_JUDGMENT_REQUIRED | wasm | `none` | 3 |

## Integrity

- No honesty promotion
- Transport 16 preserved
- Planned ≠ implemented

