"""Phase B — gated authentication & session checks (test accounts only)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin

from ..auth_identities import cookie_name_and_fp, sanitize_identity
from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import probe_url, scoped_request
from ._meta import map_for
from .base import CheckContext, CheckSpec, register
from .eval_policy import evaluate_set_cookie


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    finding.execution_mode = ExecutionMode.AUTOMATED.value
    return finding


def _login_url(ctx: CheckContext) -> str:
    path = ctx.auth_config.get("login_url") or "/api/login"
    if str(path).startswith("http"):
        return str(path)
    return urljoin(ctx.target_url + "/", str(path).lstrip("/"))


def _logout_url(ctx: CheckContext) -> str:
    path = ctx.auth_config.get("logout_url") or "/api/logout"
    if str(path).startswith("http"):
        return str(path)
    return urljoin(ctx.target_url + "/", str(path).lstrip("/"))


def _ensure_login(ctx: CheckContext) -> dict[str, Any]:
    """Perform one login; cache cookie/token header in ctx.session (no password stored)."""
    if ctx.session.get("authenticated"):
        return {"ok": True, **{k: v for k, v in ctx.session.items() if k != "password"}}

    user = ctx.credentials.get("username") or ""
    password = ctx.credentials.get("password") or ""
    token = ctx.credentials.get("token") or ""
    if token:
        ctx.session = {
            "authenticated": True,
            "auth_header": f"Bearer {token}",
            "cookie": None,
            "login_status": 200,
        }
        return {"ok": True, **ctx.session}

    if not user or not password:
        return {"ok": False, "error": "missing_credentials"}

    body_obj: dict[str, Any] = {"username": user, "password": password}
    template = ctx.auth_config.get("login_body_template")
    if isinstance(template, dict):
        body_obj = {
            k: (user if v == "{username}" else password if v == "{password}" else v)
            for k, v in template.items()
        }
    raw = json.dumps(body_obj).encode("utf-8")
    resp = scoped_request(
        _login_url(ctx),
        method="POST",
        headers={"Content-Type": "application/json"},
        body=raw,
        max_body_bytes=512,
        allow_methods=("POST",),
    )
    if not resp.get("ok"):
        return resp
    status = int(resp.get("status") or 0)
    cookie = resp.get("set_cookie")
    # Require concrete auth evidence — bare HTTP 200 (e.g. login HTML) is not success.
    bearer: str | None = None
    body = resp.get("body_snip") or ""
    try:
        data = json.loads(body) if body.strip().startswith("{") else None
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        for key in ("access_token", "token", "jwt", "id_token"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                bearer = f"Bearer {val.strip()}"
                break
    authenticated = status < 400 and bool(cookie or bearer)
    # Never keep password or raw token values beyond in-memory session headers
    pre_fp = ctx.session.get("pre_login_cookie_fp")
    post_fp = cookie_name_and_fp(cookie if isinstance(cookie, str) else None)
    ctx.session = {
        "authenticated": authenticated,
        "cookie": cookie,
        "auth_header": bearer,
        "login_status": status,
        "username_present": True,
        "pre_login_cookie_fp": pre_fp,
        "post_login_cookie_fp": post_fp,
    }
    return {"ok": True, **{k: v for k, v in ctx.session.items() if k != "cookie"}, "response_status": status}


def _auth_headers(ctx: CheckContext) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    if ctx.session.get("auth_header"):
        hdrs["Authorization"] = str(ctx.session["auth_header"])
    if ctx.session.get("cookie"):
        # Set-Cookie value may include attributes; send name=value only when possible
        raw = str(ctx.session["cookie"]).split(";", 1)[0]
        hdrs["Cookie"] = raw
    return hdrs


@register
class AuthLoginSuccessCheck:
    check_id = "auth.login_success"
    title = "Authorized test-account login"
    spec = CheckSpec(
        check_id="auth.login_success",
        title="Authorized test-account login",
        permissions=["allow_authenticated"],
        category="ATHN",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        result = _ensure_login(ctx)
        if not result.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(result.get("detail") or result.get("error")),
                    evidence={"error": result.get("error")},
                    affected=_login_url(ctx),
                )
            )
        if result.get("authenticated"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail=(
                        "Test account login succeeded for gated modules — "
                        "does not prove authentication is secure"
                    ),
                    evidence={
                        "scenario_id": "auth.login_success",
                        "login_status": result.get("login_status"),
                        "has_cookie": bool(ctx.session.get("cookie")),
                        "has_bearer": bool(result.get("auth_header") or ctx.session.get("auth_header")),
                        "identity": sanitize_identity(
                            {"username": ctx.credentials.get("username"), "identity_id": "primary"},
                            default_id="primary",
                        ),
                        "limitation": "Login success ≠ complete authentication security",
                        "evidence_strength": "prerequisite_only",
                    },
                    affected=_login_url(ctx),
                    remediation="Use strong auth for real users; keep test accounts isolated.",
                    verification="Re-login with the same authorized test account.",
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.FAIL,
                severity=Severity.HIGH,
                detail="Test account login did not establish a session",
                evidence={"login_status": result.get("login_status")},
                affected=_login_url(ctx),
            )
        )


@register
class SessCookieFlagsAuthedCheck:
    check_id = "sess.cookie_flags_authed"
    title = "Post-login cookie flags"
    spec = CheckSpec(
        check_id="sess.cookie_flags_authed",
        title="Post-login cookie flags",
        permissions=["allow_authenticated"],
        category="SESS",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        _ensure_login(ctx)
        cookie = ctx.session.get("cookie")
        if not cookie:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="No Set-Cookie observed at login (token auth or cookie not returned)",
                    evidence={"login_status": ctx.session.get("login_status")},
                    affected=_login_url(ctx),
                )
            )
        https = ctx.target_url.startswith("https://")
        result = evaluate_set_cookie(str(cookie), https=https)
        status = (
            Status.PASS
            if result["verdict"] == "pass"
            else Status.FAIL
            if result["verdict"] == "fail"
            else Status.NA
        )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=Severity.HIGH if status == Status.FAIL else Severity.INFO,
                detail=result["detail"],
                evidence={"https": https, "issues": result.get("issues"), "reviewed": result.get("reviewed")},
                affected=_login_url(ctx),
                remediation="Session cookies: HttpOnly; Secure on HTTPS; SameSite=Lax/Strict.",
                verification="Inspect Set-Cookie after authorized login.",
            )
        )


@register
class SessLogoutInvalidatesCheck:
    check_id = "sess.logout_invalidates"
    title = "Logout invalidates session"
    spec = CheckSpec(
        check_id="sess.logout_invalidates",
        title="Logout invalidates session",
        permissions=["allow_authenticated"],
        category="SESS",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        _ensure_login(ctx)
        if not ctx.session.get("authenticated"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Login required before logout check",
                    affected=_logout_url(ctx),
                )
            )
        hdrs = _auth_headers(ctx)
        logout = scoped_request(
            _logout_url(ctx),
            method="POST",
            headers={**hdrs, "Content-Type": "application/json"},
            body=b"{}",
            max_body_bytes=256,
            allow_methods=("POST", "GET"),
        )
        protected = ctx.auth_config.get("protected_url") or "/api/me"
        if not str(protected).startswith("http"):
            protected = urljoin(ctx.target_url + "/", str(protected).lstrip("/"))
        replay = scoped_request(
            str(protected),
            method="GET",
            headers=hdrs,
            max_body_bytes=256,
            allow_methods=("GET",),
        )
        replay_status = int(replay.get("status") or 0)
        ok_logout = logout.get("ok") and int(logout.get("status") or 0) < 500
        invalidated = replay_status in (401, 403)
        if ok_logout and invalidated:
            status, detail = Status.PASS, "After logout, protected resource denied the session"
        elif ok_logout and not invalidated:
            status, detail = Status.FAIL, "Session still accepted on protected resource after logout"
        else:
            status, detail = Status.ERROR, "Logout request failed"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=Severity.HIGH if status == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "logout_status": logout.get("status"),
                    "replay_status": replay_status,
                },
                affected=_logout_url(ctx),
                remediation="Invalidate server-side session on logout; clear cookies.",
                verification="After logout, replay cookie must get 401/403.",
            )
        )


@register
class AuthCacheHeadersAuthedCheck:
    check_id = "auth.cache_headers_authed"
    title = "Cache-Control on authenticated responses"
    spec = CheckSpec(
        check_id="auth.cache_headers_authed",
        title="Cache-Control on authenticated responses",
        permissions=["allow_authenticated"],
        category="ATHN",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        _ensure_login(ctx)
        if not ctx.session.get("authenticated"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Authenticated session required",
                    affected=ctx.target_url,
                )
            )
        path = ctx.auth_config.get("protected_url") or "/api/me"
        if str(path).startswith("http"):
            resp = scoped_request(str(path), method="GET", headers=_auth_headers(ctx), max_body_bytes=256)
        else:
            resp = probe_url(ctx.target_url, str(path), extra_headers=_auth_headers(ctx), max_body_bytes=256)
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=str(path),
                )
            )
        cc = ((resp.get("security_headers") or {}).get("cache-control") or "").lower()
        if "no-store" in cc or "private" in cc or "no-cache" in cc:
            status, detail = Status.PASS, "Authenticated response sets cache-restricting headers"
        else:
            status, detail = Status.FAIL, "Authenticated response missing no-store/private Cache-Control"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=Severity.MEDIUM if status == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={"cache-control": cc or None, "status": resp.get("status")},
                affected=str(path),
            )
        )


@register
class AuthLockoutSafeCheck:
    check_id = "auth.lockout_policy_safe"
    title = "Lockout policy (safe 1–2 failed logins)"
    spec = CheckSpec(
        check_id="auth.lockout_policy_safe",
        title="Lockout policy safe probe",
        permissions=["allow_authenticated"],
        category="ATHN",
        safe_policy="At most 2 failed logins against supplied test username only",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        if not ctx.allow_lockout_probe:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Enable --allow-lockout-probe to run at most 2 failed logins on the test account",
                    affected=_login_url(ctx),
                )
            )
        user = ctx.credentials.get("username") or ""
        if not user:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Test username required",
                    affected=_login_url(ctx),
                )
            )
        statuses = []
        for _ in range(2):
            body = json.dumps({"username": user, "password": "security-coach-wrong-password"}).encode()
            resp = scoped_request(
                _login_url(ctx),
                method="POST",
                headers={"Content-Type": "application/json"},
                body=body,
                max_body_bytes=256,
                allow_methods=("POST",),
            )
            statuses.append(resp.get("status"))
        # Evidence only — do not assert lockout exists (apps differ); Fail if 200 on wrong password
        if any(s == 200 for s in statuses):
            status, detail = Status.FAIL, "Wrong-password login returned 200"
            sev = Severity.HIGH
        else:
            status, detail = Status.PASS, "Wrong-password attempts did not return success"
            sev = Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail=detail,
                evidence={"attempt_statuses": statuses, "attempts": 2},
                affected=_login_url(ctx),
                remediation="Enforce lockout/backoff/MFA after failed attempts.",
                verification="Confirm failed logins never return success for wrong passwords.",
            )
        )


@register
class AuthFailedLoginOnceCheck:
    check_id = "auth.failed_login_once"
    title = "Single failed login does not succeed"
    spec = CheckSpec(
        check_id="auth.failed_login_once",
        title="Single failed login does not succeed",
        permissions=["allow_authenticated"],
        category="ATHN",
        safe_policy="Exactly one wrong-password attempt against authorized test username",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        user = ctx.credentials.get("username") or ""
        if not user:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Test username required for failed-login scenario",
                    evidence={"scenario_id": "auth.failed_login_once"},
                    affected=_login_url(ctx),
                )
            )
        body = json.dumps({"username": user, "password": "security-coach-invalid-once"}).encode()
        resp = scoped_request(
            _login_url(ctx),
            method="POST",
            headers={"Content-Type": "application/json"},
            body=body,
            max_body_bytes=512,
            allow_methods=("POST",),
        )
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=_login_url(ctx),
                )
            )
        status_code = int(resp.get("status") or 0)
        set_cookie = resp.get("set_cookie")
        # Success evidence would be session material on wrong password
        if status_code < 400 and set_cookie:
            st, detail, sev = (
                Status.FAIL,
                "Wrong-password login returned success with Set-Cookie",
                Severity.HIGH,
            )
        elif status_code == 200 and not set_cookie:
            # Ambiguous HTML login page 200
            st, detail, sev = (
                Status.MANUAL,
                "Wrong-password response was HTTP 200 without Set-Cookie — confirm no session issued",
                Severity.MEDIUM,
            )
        else:
            st, detail, sev = (
                Status.PASS,
                f"Wrong-password attempt did not establish a session (status={status_code})",
                Severity.INFO,
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "auth.failed_login_once",
                    "status": status_code,
                    "set_cookie_present": bool(set_cookie),
                    "attempts": 1,
                    "limitation": "Single attempt only — not lockout/MFA/policy completeness",
                },
                affected=_login_url(ctx),
                remediation="Reject invalid credentials without issuing a session.",
                verification="One wrong-password POST must not return a session cookie/token.",
            )
        )


@register
class AuthErrorDisclosureCheck:
    check_id = "auth.error_disclosure"
    title = "Auth failure error disclosure"
    spec = CheckSpec(
        check_id="auth.error_disclosure",
        title="Auth failure error disclosure",
        permissions=["allow_authenticated"],
        category="ATHN",
        safe_policy="One invalid login; inspect sanitized markers only",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        user = ctx.credentials.get("username") or "security-coach-test-user"
        body = json.dumps({"username": user, "password": "security-coach-invalid-once"}).encode()
        resp = scoped_request(
            _login_url(ctx),
            method="POST",
            headers={"Content-Type": "application/json"},
            body=body,
            max_body_bytes=512,
            allow_methods=("POST",),
        )
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=_login_url(ctx),
                )
            )
        text = (resp.get("body_snip") or "").lower()
        markers = [
            m
            for m in (
                "traceback (most recent call last)",
                "stack trace",
                "sqlalchemy",
                "postgres",
                "mysql",
                "/var/www/",
                "exception",
                "werkzeug",
            )
            if m in text
        ]
        if markers:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    detail="Authentication failure response contains diagnostic markers",
                    evidence={
                        "scenario_id": "auth.error_disclosure",
                        "status": resp.get("status"),
                        "markers": markers,
                    },
                    affected=_login_url(ctx),
                    remediation="Return generic authentication errors to clients.",
                    verification="Failed login bodies must not include stack/SQL/path details.",
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail="No stack/SQL/path markers on single failed-login sample",
                evidence={
                    "scenario_id": "auth.error_disclosure",
                    "status": resp.get("status"),
                    "limitation": "Single sample — not all auth error surfaces",
                },
                affected=_login_url(ctx),
            )
        )


@register
class SessSessionRotationCheck:
    check_id = "sess.session_rotation"
    title = "Session identifier rotation on login"
    spec = CheckSpec(
        check_id="sess.session_rotation",
        title="Session identifier rotation on login",
        permissions=["allow_authenticated"],
        category="SESS",
        safe_policy="Compare cookie fingerprints only; never store raw session IDs",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        # Capture anonymous/pre-login cookie if any
        pre = scoped_request(
            _login_url(ctx),
            method="GET",
            max_body_bytes=256,
            allow_methods=("GET", "HEAD"),
        )
        pre_fp = cookie_name_and_fp(pre.get("set_cookie") if pre.get("ok") else None)
        ctx.session["pre_login_cookie_fp"] = pre_fp
        # Force fresh login
        ctx.session.pop("authenticated", None)
        result = _ensure_login(ctx)
        if not result.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(result.get("detail") or result.get("error")),
                    affected=_login_url(ctx),
                )
            )
        if not ctx.session.get("authenticated"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Login did not establish a session — cannot evaluate rotation",
                    evidence={"scenario_id": "sess.session_rotation"},
                    affected=_login_url(ctx),
                )
            )
        post_fp = ctx.session.get("post_login_cookie_fp") or cookie_name_and_fp(
            ctx.session.get("cookie") if isinstance(ctx.session.get("cookie"), str) else None
        )
        if not pre_fp.get("value_fp") or not post_fp.get("value_fp"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="Insufficient cookie material to compare pre/post login fingerprints",
                    evidence={
                        "scenario_id": "sess.session_rotation",
                        "pre": {k: pre_fp.get(k) for k in ("name", "value_fp")},
                        "post": {k: post_fp.get(k) for k in ("name", "value_fp")},
                        "limitation": "Token-only auth or missing Set-Cookie cannot prove fixation resistance",
                    },
                    affected=_login_url(ctx),
                )
            )
        same = (
            pre_fp.get("name") == post_fp.get("name")
            and pre_fp.get("value_fp") == post_fp.get("value_fp")
        )
        if same:
            st, detail, sev = (
                Status.FAIL,
                "Session cookie fingerprint unchanged across login (fixation risk indicator)",
                Severity.HIGH,
            )
        else:
            st, detail, sev = (
                Status.PASS,
                "Session cookie fingerprint changed after login",
                Severity.INFO,
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "sess.session_rotation",
                    "pre": {"name": pre_fp.get("name"), "value_fp": pre_fp.get("value_fp")},
                    "post": {"name": post_fp.get("name"), "value_fp": post_fp.get("value_fp")},
                    "limitation": "Fingerprint comparison only — not full session-fixation suite",
                },
                affected=_login_url(ctx),
                remediation="Issue a new session identifier upon authentication.",
                verification="Pre-login and post-login session cookie values must differ.",
            )
        )


@register
class SessJwtAlgHintCheck:
    check_id = "sess.jwt_alg_hint"
    title = "JWT alg header hint (informational)"
    spec = CheckSpec(
        check_id="sess.jwt_alg_hint",
        title="JWT alg header hint",
        permissions=["allow_authenticated"],
        category="SESS",
        safe_policy="Decode JWT header only; no signature attacks",
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        token = ctx.credentials.get("token") or ""
        if not token and ctx.session.get("auth_header"):
            token = str(ctx.session["auth_header"]).replace("Bearer ", "")
        if not token or token.count(".") < 2:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="No JWT bearer token supplied",
                    affected=ctx.target_url,
                )
            )
        import base64

        try:
            hdr_b64 = token.split(".")[0]
            pad = "=" * (-len(hdr_b64) % 4)
            hdr = json.loads(base64.urlsafe_b64decode(hdr_b64 + pad))
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=f"JWT header decode failed: {exc}",
                    affected=ctx.target_url,
                )
            )
        alg = str(hdr.get("alg") or "")
        if alg.lower() == "none":
            status, sev, detail = Status.FAIL, Severity.HIGH, "JWT alg is none"
        elif alg.upper() in ("HS256", "RS256", "ES256", "PS256"):
            status, sev, detail = Status.PASS, Severity.INFO, f"JWT alg={alg}"
        else:
            status, sev, detail = Status.FAIL, Severity.MEDIUM, f"Unexpected JWT alg={alg}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail=detail,
                evidence={"alg": alg, "typ": hdr.get("typ")},
                affected=ctx.target_url,
                remediation="Reject alg=none; use asymmetric algs where appropriate.",
                verification="Inspect JWT header alg on issued tokens.",
            )
        )
