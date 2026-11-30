# Coverage matrix — Security Coach

Generated from the implementation registry. **has_automation** means ≥1 safe probe maps to the entry; it does **not** mean the full WSTG case is complete.

- Checklist-70: **70** entries (14 with automation, 56 manual-only)
- WSTG-136: **136** entries (32 with automation, 104 manual-only)

has_automation means at least one safe automated probe maps to the entry. Every entry also has an explicit guided manual procedure. Automation alone never implies the whole WSTG case is fully tested.

## Checklist-70

| ID | Title | Workflow | Automated checks |
|----|-------|----------|------------------|
| 1 | Exposed DB credentials | manual | `—` |
| 2 | Public .env files | automated+manual | `exposure.env, recon.sensitive_paths` |
| 3 | Hardcoded secrets | manual | `—` |
| 4 | Weak auth | automated+manual | `auth.lockout_policy_safe, auth.login_success, sess.logout_invalidates` |
| 5 | Missing authz check | automated+manual | `api.auth_required, authz.horizontal_idor, authz.unauth_protected` |
| 6 | Cross user access | automated+manual | `authz.horizontal_idor` |
| 7 | Open DB permissions | manual | `—` |
| 8 | Cloud service misconfig | manual | `—` |
| 9 | Unprotected admin route | automated+manual | `authz.unauth_protected, authz.vertical_admin, recon.sensitive_paths` |
| 10 | Exposed prod debug tools | automated+manual | `recon.sensitive_paths` |
| 11 | Logs leak secrets | manual | `—` |
| 12 | Verbose prod errors | automated+manual | `errh.stack_trace_leak` |
| 13 | Secrets in git | manual | `—` |
| 14 | Secrets in JS | manual | `—` |
| 15 | Client-only security | manual | `—` |
| 16 | Input validation | manual | `—` |
| 17 | SQL injection | manual | `—` |
| 18 | NoSQL injection | manual | `—` |
| 19 | XSS | manual | `—` |
| 20 | CSRF | manual | `—` |
| 21 | Insecure file uploads | manual | `—` |
| 22 | Path traversal | manual | `—` |
| 23 | SSRF | manual | `—` |
| 24 | Broken password reset | manual | `—` |
| 25 | Weak session mgmt | manual | `—` |
| 26 | JWT secrets | manual | `—` |
| 27 | Permissive CORS | automated+manual | `api.cors_credentialed, config.cors_preflight, headers.cors_wildcard` |
| 28 | Rate limits | manual | `—` |
| 29 | Exposed environments | manual | `—` |
| 30 | Default credentials | manual | `—` |
| 31 | Unsigned webhooks | manual | `—` |
| 32 | FE payment checks | manual | `—` |
| 33 | IDOR / BOLA | manual | `—` |
| 34 | APIs + user input | automated+manual | `api.auth_required, api.content_type_enforce, api.cors_credentialed, api.https_only, api.mass_assignment_safe, api.rate_limit_hint` |
| 35 | Exposed logs | manual | `—` |
| 36 | Exposed source maps | manual | `—` |
| 37 | Vulnerable dependencies | manual | `—` |
| 38 | Malicious packages | manual | `—` |
| 39 | Prompt injection | manual | `—` |
| 40 | Unpermissioned AI access | manual | `—` |
| 41 | Excessive DB permissions | manual | `—` |
| 42 | Missing audit logs | manual | `—` |
| 43 | No security monitoring | manual | `—` |
| 44 | No backups/restore | manual | `—` |
| 45 | Exposed internal dashboards | manual | `—` |
| 46 | Missing security headers | automated+manual | `config.http_methods, headers.cache_control, headers.coop, headers.corp, headers.csp, headers.nosniff, headers.permissions_policy, headers.referrer_policy, headers.xfo, transport.hsts, transport.https, transport.tls_cert` |
| 47 | Insecure cookie settings | automated+manual | `cookies.flags, sess.cookie_flags_authed, sess.jwt_alg_hint` |
| 48 | Unencrypted data | automated+manual | `api.https_only, crypt.mixed_content_hint, transport.https, transport.tls_cert` |
| 49 | Poor tenant isolation | manual | `—` |
| 50 | Unreviewed code | manual | `—` |
| 51 | Mass assignment | manual | `—` |
| 52 | Command injection | manual | `—` |
| 53 | Insecure deserialisation | manual | `—` |
| 54 | Misconfigured OAuth | manual | `—` |
| 55 | No MFA | manual | `—` |
| 56 | Account enumeration | manual | `—` |
| 57 | Business logic abuse | manual | `—` |
| 58 | Race conditions | manual | `—` |
| 59 | Webhook replay | manual | `—` |
| 60 | Insecure CI/CD | manual | `—` |
| 61 | Untrusted build actions | manual | `—` |
| 62 | Unpinned build dependencies | manual | `—` |
| 63 | Checks fail open | manual | `—` |
| 64 | Missing timeouts | manual | `—` |
| 65 | Sensitive info leak | automated+manual | `recon.fingerprint, recon.metafiles, recon.sensitive_paths` |
| 66 | Invalid AI output | manual | `—` |
| 67 | Excessive AI permissions | manual | `—` |
| 68 | Sensitive browser storage | automated+manual | `cookies.flags, sess.cookie_flags_authed` |
| 69 | Open redirects | manual | `—` |
| 70 | Unsecured endpoints | manual | `—` |

## WSTG-136

| ID | Category | Title | Workflow | Automated checks |
|----|----------|-------|----------|------------------|
| WSTG-INFO-01 | INFO | Search engine recon | manual | `—` |
| WSTG-INFO-02 | INFO | Fingerprint web server | automated+manual | `config.security_txt, exposure.server_header, recon.fingerprint` |
| WSTG-INFO-03 | INFO | Metafiles leakage | automated+manual | `exposure.noindex, recon.metafiles` |
| WSTG-INFO-04 | INFO | Attack surface ID | manual | `—` |
| WSTG-INFO-05 | INFO | Page content leakage | automated+manual | `exposure.env, recon.sensitive_paths` |
| WSTG-INFO-06 | INFO | Entry points | manual | `—` |
| WSTG-INFO-07 | INFO | Map execution paths | manual | `—` |
| WSTG-INFO-08 | INFO | Fingerprint framework | automated+manual | `recon.fingerprint` |
| WSTG-INFO-09 | INFO | Map architecture | manual | `—` |
| WSTG-CONF-01 | CONF | Network infra config | manual | `—` |
| WSTG-CONF-02 | CONF | App platform config | manual | `—` |
| WSTG-CONF-03 | CONF | Backup/unreferenced files | automated+manual | `exposure.env, recon.sensitive_paths` |
| WSTG-CONF-04 | CONF | Admin interfaces | automated+manual | `recon.sensitive_paths` |
| WSTG-CONF-05 | CONF | HTTP methods | automated+manual | `config.http_methods` |
| WSTG-CONF-06 | CONF | HSTS | automated+manual | `transport.hsts` |
| WSTG-CONF-07 | CONF | File permissions | manual | `—` |
| WSTG-CONF-08 | CONF | Subdomain takeover | manual | `—` |
| WSTG-CONF-09 | CONF | Cloud storage | manual | `—` |
| WSTG-CONF-10 | CONF | CSP | automated+manual | `headers.csp` |
| WSTG-CONF-11 | CONF | Path confusion | manual | `—` |
| WSTG-CONF-12 | CONF | Browser security controls | automated+manual | `headers.nosniff, headers.permissions_policy, headers.referrer_policy, headers.xfo` |
| WSTG-CONF-13 | CONF | Feature flag bypass | manual | `—` |
| WSTG-CONF-14 | CONF | Web cache poisoning | manual | `—` |
| WSTG-IDNT-01 | IDNT | Role definitions | manual | `—` |
| WSTG-IDNT-02 | IDNT | Registration | manual | `—` |
| WSTG-IDNT-03 | IDNT | Account provisioning | manual | `—` |
| WSTG-IDNT-04 | IDNT | Account enumeration | manual | `—` |
| WSTG-IDNT-05 | IDNT | Email verification | manual | `—` |
| WSTG-ATHN-01 | ATHN | Default credentials | manual | `—` |
| WSTG-ATHN-02 | ATHN | Lockout mechanism | automated+manual | `auth.lockout_policy_safe` |
| WSTG-ATHN-03 | ATHN | Bypass authentication | manual | `—` |
| WSTG-ATHN-04 | ATHN | Remember password | manual | `—` |
| WSTG-ATHN-05 | ATHN | Browser cache weaknesses | automated+manual | `auth.cache_headers_authed, headers.cache_control` |
| WSTG-ATHN-06 | ATHN | Weak auth methods | automated+manual | `auth.login_success` |
| WSTG-ATHN-07 | ATHN | Security questions | manual | `—` |
| WSTG-ATHN-08 | ATHN | Password reset | manual | `—` |
| WSTG-ATHN-09 | ATHN | Alt channel weaker auth | manual | `—` |
| WSTG-ATHN-10 | ATHN | MFA | manual | `—` |
| WSTG-ATHN-11 | ATHN | SAML | manual | `—` |
| WSTG-ATHN-12 | ATHN | Passkeys/WebAuthn | manual | `—` |
| WSTG-ATHN-13 | ATHN | OIDC RP | automated+manual | `recon.well_known_openid` |
| WSTG-ATHZ-01 | ATHZ | Path traversal | manual | `—` |
| WSTG-ATHZ-02 | ATHZ | Bypass authz schema | automated+manual | `authz.unauth_protected` |
| WSTG-ATHZ-03 | ATHZ | Privilege escalation | automated+manual | `authz.vertical_admin` |
| WSTG-ATHZ-04 | ATHZ | IDOR | automated+manual | `authz.horizontal_idor` |
| WSTG-ATHZ-05 | ATHZ | OAuth weaknesses | manual | `—` |
| WSTG-SESS-01 | SESS | Session schema | manual | `—` |
| WSTG-SESS-02 | SESS | Cookie attributes | automated+manual | `cookies.flags, sess.cookie_flags_authed` |
| WSTG-SESS-03 | SESS | Session fixation | manual | `—` |
| WSTG-SESS-04 | SESS | Exposed session vars | manual | `—` |
| WSTG-SESS-05 | SESS | CSRF | manual | `—` |
| WSTG-SESS-06 | SESS | Logout | automated+manual | `sess.logout_invalidates` |
| WSTG-SESS-07 | SESS | Session timeout | manual | `—` |
| WSTG-SESS-08 | SESS | Session puzzling | manual | `—` |
| WSTG-SESS-09 | SESS | Session hijacking | manual | `—` |
| WSTG-SESS-10 | SESS | JWT | automated+manual | `sess.jwt_alg_hint` |
| WSTG-SESS-11 | SESS | Concurrent sessions | manual | `—` |
| WSTG-INJT-01 | INJT | Reflected XSS | manual | `—` |
| WSTG-INJT-02 | INJT | Stored XSS | manual | `—` |
| WSTG-INJT-03 | INJT | HPP | manual | `—` |
| WSTG-INJT-04 | INJT | SQL injection | manual | `—` |
| WSTG-INJT-05 | INJT | LDAP injection | manual | `—` |
| WSTG-INJT-06 | INJT | XML injection | manual | `—` |
| WSTG-INJT-07 | INJT | SSI injection | manual | `—` |
| WSTG-INJT-08 | INJT | XPath injection | manual | `—` |
| WSTG-INJT-09 | INJT | IMAP/SMTP injection | manual | `—` |
| WSTG-INJT-10 | INJT | Code injection | manual | `—` |
| WSTG-INJT-11 | INJT | Command injection | manual | `—` |
| WSTG-INJT-12 | INJT | Format string | manual | `—` |
| WSTG-INJT-13 | INJT | Incubated vulnerability | manual | `—` |
| WSTG-INJT-14 | INJT | HTTP response splitting | manual | `—` |
| WSTG-INJT-15 | INJT | HTTP request smuggling | manual | `—` |
| WSTG-INJT-16 | INJT | Host header injection | manual | `—` |
| WSTG-INJT-17 | INJT | SSTI | manual | `—` |
| WSTG-INJT-18 | INJT | SSRF | manual | `—` |
| WSTG-INJT-19 | INJT | Mass assignment | manual | `—` |
| WSTG-INJT-20 | INJT | CSV injection | manual | `—` |
| WSTG-INJT-21 | INJT | Prototype pollution | manual | `—` |
| WSTG-INJT-22 | INJT | Insecure deserialization | manual | `—` |
| WSTG-INJT-23 | INJT | Open redirect | manual | `—` |
| WSTG-INJT-24 | INJT | Unicode normalization | manual | `—` |
| WSTG-INJT-25 | INJT | JSON parser differentials | manual | `—` |
| WSTG-INJT-26 | INJT | Doc rendering injection | manual | `—` |
| WSTG-INJT-27 | INJT | ReDoS | manual | `—` |
| WSTG-ERRH-01 | ERRH | Improper error handling | automated+manual | `errh.stack_trace_leak` |
| WSTG-CRYP-01 | CRYP | Weak TLS | automated+manual | `transport.hsts, transport.https, transport.tls_cert` |
| WSTG-CRYP-02 | CRYP | Padding oracle | manual | `—` |
| WSTG-CRYP-03 | CRYP | Sensitive on cleartext | automated+manual | `api.https_only, cookies.flags, crypt.mixed_content_hint, transport.https, transport.tls_cert` |
| WSTG-CRYP-04 | CRYP | Weak crypto primitives | manual | `—` |
| WSTG-BUSL-01 | BUSL | Business logic validation | manual | `—` |
| WSTG-BUSL-02 | BUSL | Forge requests | manual | `—` |
| WSTG-BUSL-03 | BUSL | Integrity checks | manual | `—` |
| WSTG-BUSL-04 | BUSL | Process timing | manual | `—` |
| WSTG-BUSL-05 | BUSL | Function use limits | manual | `—` |
| WSTG-BUSL-06 | BUSL | Circumvent workflows | manual | `—` |
| WSTG-BUSL-07 | BUSL | Misuse defenses | manual | `—` |
| WSTG-BUSL-08 | BUSL | Unexpected file types | manual | `—` |
| WSTG-BUSL-09 | BUSL | Malicious uploads | manual | `—` |
| WSTG-BUSL-10 | BUSL | Payment functionality | manual | `—` |
| WSTG-BUSL-11 | BUSL | Denial of inventory | manual | `—` |
| WSTG-CLNT-01 | CLNT | DOM XSS | manual | `—` |
| WSTG-CLNT-02 | CLNT | JavaScript execution | manual | `—` |
| WSTG-CLNT-03 | CLNT | HTML injection | manual | `—` |
| WSTG-CLNT-04 | CLNT | Client URL redirect | manual | `—` |
| WSTG-CLNT-05 | CLNT | CSS injection | manual | `—` |
| WSTG-CLNT-06 | CLNT | Client resource manip | manual | `—` |
| WSTG-CLNT-07 | CLNT | CORS | automated+manual | `api.cors_credentialed, config.cors_preflight, headers.cors_wildcard` |
| WSTG-CLNT-08 | CLNT | Clickjacking | automated+manual | `headers.xfo` |
| WSTG-CLNT-09 | CLNT | WebSockets | manual | `—` |
| WSTG-CLNT-10 | CLNT | Web Messaging | manual | `—` |
| WSTG-CLNT-11 | CLNT | Browser storage | manual | `—` |
| WSTG-CLNT-12 | CLNT | XSSI | manual | `—` |
| WSTG-CLNT-13 | CLNT | Reverse tabnabbing | manual | `—` |
| WSTG-CLNT-14 | CLNT | Client template injection | manual | `—` |
| WSTG-CLNT-15 | CLNT | DOM clobbering | manual | `—` |
| WSTG-CLNT-16 | CLNT | Cross-site leaks | automated+manual | `headers.coop, headers.corp` |
| WSTG-CLNT-17 | CLNT | Client path traversal | manual | `—` |
| WSTG-CLNT-18 | CLNT | Service workers | manual | `—` |
| WSTG-CLNT-19 | CLNT | DNS rebinding | manual | `—` |
| WSTG-CLNT-20 | CLNT | SSE | manual | `—` |
| WSTG-APIT-01 | APIT | API recon | automated+manual | `api.content_type_enforce, api.cors_credentialed, api.https_only` |
| WSTG-APIT-02 | APIT | BOLA | automated+manual | `authz.horizontal_idor` |
| WSTG-APIT-03 | APIT | Excessive data exposure | manual | `—` |
| WSTG-APIT-04 | APIT | BFLA | automated+manual | `authz.vertical_admin` |
| WSTG-APIT-05 | APIT | API authentication | automated+manual | `api.auth_required` |
| WSTG-APIT-06 | APIT | Rate limiting | automated+manual | `api.rate_limit_hint` |
| WSTG-APIT-07 | APIT | API mass assignment | automated+manual | `api.mass_assignment_safe` |
| WSTG-APIT-09 | APIT | Inbound webhooks | manual | `—` |
| WSTG-APIT-10 | APIT | gRPC | manual | `—` |
| WSTG-APIT-99 | APIT | GraphQL | manual | `—` |
| WSTG-WASM-01 | WASM | WebAssembly 1 | manual | `—` |
| WSTG-WASM-02 | WASM | WebAssembly 2 | manual | `—` |
| WSTG-WASM-03 | WASM | WebAssembly 3 | manual | `—` |
| WSTG-WASM-04 | WASM | WebAssembly 4 | manual | `—` |
| WSTG-WASM-05 | WASM | WebAssembly 5 | manual | `—` |
| WSTG-WASM-06 | WASM | WebAssembly 6 | manual | `—` |
