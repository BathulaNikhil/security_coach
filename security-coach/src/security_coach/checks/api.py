"""Phase D — bounded API security checks."""

from __future__ import annotations

import json
from urllib.parse import urljoin, urlparse

from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import probe_url as _probe_url
from ..probes.http import scoped_request
from ..scope import ScopeError, assert_in_scope
from ._meta import map_for
from .base import CheckContext, CheckSpec, register
from .eval_policy import _body_fp, classify_access_response, evaluate_cors, redact_body_markers


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    finding.execution_mode = ExecutionMode.AUTOMATED.value
    return finding


def _api_root(ctx: CheckContext) -> str:
    base = ctx.api_base or ctx.auth_config.get("api_base") or ctx.target_url
    return str(base).rstrip("/")


def _join(base: str, path: str) -> str:
    if path.startswith("http"):
        return path
    return urljoin(base + "/", path.lstrip("/"))


def _ensure_api_scope(url: str) -> Finding | None:
    try:
        assert_in_scope(url)
    except ScopeError as exc:
        return Finding(
            check_id="api.scope",
            title="API scope",
            status=Status.BLOCKED,
            severity=Severity.INFO,
            detail=str(exc),
            evidence={"error": "scope_denied"},
        )
    return None


def _gated(ctx: CheckContext, check_id: str, title: str) -> Finding | None:
    blocked = ctx.api_gate_blocked(check_id, title)
    return _enrich(blocked) if blocked else None


@register
class ApiHttpsOnlyCheck:
    check_id = "api.https_only"
    title = "API base uses HTTPS"
    spec = CheckSpec(check_id="api.https_only", title="API HTTPS", category="APIT")

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gated(ctx, self.check_id, self.title)
        if gated:
            return gated
        base = _api_root(ctx)
        scheme = urlparse(base if "://" in base else f"https://{base}").scheme
        if scheme == "https":
            st, sev, detail = Status.PASS, Severity.INFO, "API base uses HTTPS"
        elif scheme == "http":
            st, sev, detail = Status.FAIL, Severity.HIGH, "API base uses cleartext HTTP"
        else:
            st, sev, detail = Status.ERROR, Severity.MEDIUM, "Unknown API scheme"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={"api_base": base, "scheme": scheme},
                affected=base,
            )
        )


@register
class ApiCorsCredentialedCheck:
    check_id = "api.cors_credentialed"
    title = "API CORS credentialed wildcard"
    spec = CheckSpec(check_id="api.cors_credentialed", title="API CORS", category="APIT")

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gated(ctx, self.check_id, self.title)
        if gated:
            return gated
        base = _api_root(ctx)
        path = ctx.auth_config.get("api_cors_path") or "/"
        url = _join(base, str(path))
        blocked = _ensure_api_scope(url)
        if blocked:
            blocked.check_id = self.check_id
            blocked.title = self.title
            return _enrich(blocked)
        resp = scoped_request(
            url,
            method="OPTIONS",
            headers={
                "Origin": "https://security-coach-cors-probe.example",
                "Access-Control-Request-Method": "GET",
            },
            max_body_bytes=0,
            allow_methods=("OPTIONS", "GET"),
        )
        if not resp.get("ok"):
            # Fallback GET
            resp = scoped_request(url, method="GET", max_body_bytes=256, allow_methods=("GET",))
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        headers = resp.get("security_headers") or {}
        result = evaluate_cors(headers, set_cookie_present=bool(headers.get("set-cookie")))
        if result["verdict"] == "na":
            st = Status.NA
        elif result["verdict"] == "fail":
            st = Status.FAIL
        else:
            st = Status.PASS
        sev = Severity.HIGH if result.get("severity") == "high" else (
            Severity.MEDIUM if st == Status.FAIL else Severity.INFO
        )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=result.get("detail") or "",
                evidence={"acao": result.get("acao"), "acac": result.get("acac")},
                affected=url,
            )
        )


@register
class ApiAuthRequiredCheck:
    check_id = "api.auth_required"
    title = "API protected route requires auth"
    spec = CheckSpec(check_id="api.auth_required", title="API auth required", category="APIT")

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gated(ctx, self.check_id, self.title)
        if gated:
            return gated
        base = _api_root(ctx)
        path = ctx.auth_config.get("api_protected_path") or ctx.auth_config.get("protected_url") or "/api/me"
        url = _join(base, str(path))
        blocked = _ensure_api_scope(url)
        if blocked:
            blocked.check_id = self.check_id
            blocked.title = self.title
            return _enrich(blocked)
        resp = scoped_request(url, method="GET", max_body_bytes=512, allow_methods=("GET",))
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        baseline: set[str] = set()
        for base_path in ("/", "/__security_coach_spa_canary__"):
            base = _probe_url(ctx.target_url, base_path, max_body_bytes=512)
            markers = redact_body_markers(base.get("body_snip") or "")
            fp = _body_fp(base.get("body_snip"))
            if base.get("ok") and base.get("status") == 200 and markers.get("looks_html") and fp:
                baseline.add(fp)
        classified = classify_access_response(
            code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=baseline,
        )
        cls = classified["class"]
        if cls == "denied":
            st, detail = Status.PASS, f"Unauth API call denied ({code})"
        elif cls == "granted":
            st, detail = Status.FAIL, "Protected API path returned accessible 200 without credentials"
        elif code == 404:
            st, detail = Status.NA, "Protected API path not found (configure api_protected_path)"
        elif cls in ("spa_soft_404", "html_unconfirmed"):
            st, detail = (
                Status.MANUAL,
                f"HTML 200 classified as {cls} — not treated as API auth success/failure",
            )
        else:
            st, detail = Status.NA, f"Status {code}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "status": code,
                    "access_class": cls,
                    "fp": classified.get("fp"),
                    "na_justification": detail if st == Status.NA else None,
                    "reviewer": "security-coach-api" if st == Status.NA else None,
                },
                affected=url,
            )
        )


@register
class ApiRateLimitHintCheck:
    check_id = "api.rate_limit_hint"
    title = "API rate-limit hint (≤3 identical requests)"
    spec = CheckSpec(
        check_id="api.rate_limit_hint",
        title="API rate-limit hint",
        category="APIT",
        safe_policy="At most 3 identical GETs",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gated(ctx, self.check_id, self.title)
        if gated:
            return gated
        base = _api_root(ctx)
        path = ctx.auth_config.get("api_rate_path") or ctx.auth_config.get("api_protected_path") or "/api/me"
        url = _join(base, str(path))
        blocked = _ensure_api_scope(url)
        if blocked:
            blocked.check_id = self.check_id
            blocked.title = self.title
            return _enrich(blocked)
        statuses = []
        saw_429 = False
        for _ in range(3):
            resp = scoped_request(url, method="GET", max_body_bytes=128, allow_methods=("GET",))
            code = resp.get("status") if resp.get("ok") else None
            statuses.append(code)
            if code == 429:
                saw_429 = True
        if saw_429:
            st, detail = Status.PASS, "Observed HTTP 429 within 3 requests"
        else:
            st, detail = Status.NA, "No 429 in 3 requests (does not prove absence of rate limits)"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.INFO,
                detail=detail,
                evidence={"statuses": statuses},
                affected=url,
                remediation="Apply rate limits on auth and sensitive API routes.",
                verification="Burst requests should eventually yield 429 or equivalent.",
            )
        )


@register
class ApiContentTypeEnforceCheck:
    check_id = "api.content_type_enforce"
    title = "API rejects wrong Content-Type on POST"
    spec = CheckSpec(check_id="api.content_type_enforce", title="Content-Type enforce", category="APIT")

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gated(ctx, self.check_id, self.title)
        if gated:
            return gated
        base = _api_root(ctx)
        path = ctx.auth_config.get("api_post_path") or "/api/echo"
        url = _join(base, str(path))
        blocked = _ensure_api_scope(url)
        if blocked:
            blocked.check_id = self.check_id
            blocked.title = self.title
            return _enrich(blocked)
        resp = scoped_request(
            url,
            method="POST",
            headers={"Content-Type": "text/plain"},
            body=b"not-json",
            max_body_bytes=256,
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
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        if code in (400, 415, 422):
            st, detail = Status.PASS, f"Wrong Content-Type rejected ({code})"
        elif code == 404:
            st, detail = Status.NA, "POST path not found (configure api_post_path)"
        elif code == 200:
            st, detail = Status.FAIL, "API accepted text/plain body where JSON expected"
        else:
            st, detail = Status.NA, f"Status {code}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.MEDIUM if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={"status": code},
                affected=url,
            )
        )


@register
class ApiMassAssignmentSafeCheck:
    check_id = "api.mass_assignment_safe"
    title = "API mass-assignment safe probe"
    spec = CheckSpec(
        check_id="api.mass_assignment_safe",
        title="Mass assignment safe probe",
        category="APIT",
        safe_policy="Single POST with benign extra field only",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gated(ctx, self.check_id, self.title)
        if gated:
            return gated
        base = _api_root(ctx)
        path = ctx.auth_config.get("api_post_path") or "/api/echo"
        url = _join(base, str(path))
        blocked = _ensure_api_scope(url)
        if blocked:
            blocked.check_id = self.check_id
            blocked.title = self.title
            return _enrich(blocked)
        payload = {"name": "security-coach", "is_admin": True}
        resp = scoped_request(
            url,
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps(payload).encode("utf-8"),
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
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        body = (resp.get("body_snip") or "").lower()
        if code == 404:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="POST path not found (configure api_post_path)",
                    evidence={"status": code},
                    affected=url,
                )
            )
        if "is_admin" in body and ("true" in body or "1" in body):
            st, detail = Status.FAIL, "Response appears to echo/accept is_admin field"
            sev = Severity.HIGH
        elif code in (400, 422):
            st, detail = Status.PASS, "Server rejected unexpected field/payload"
            sev = Severity.INFO
        else:
            st, detail = Status.NA, "Inconclusive — no clear acceptance of privileged field"
            sev = Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={"status": code, "echoed_admin_marker": "is_admin" in body},
                affected=url,
                remediation="Ignore unknown/privileged fields; use allow-listed DTOs.",
                verification="Extra is_admin field must not be accepted into privileged state.",
            )
        )
