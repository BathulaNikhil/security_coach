"""Phase A — additional unauthenticated safe probes."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import probe_url, scoped_request
from ._meta import map_for
from .base import CheckContext, CheckSpec, register
from .eval_policy import evaluate_cache_control


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    return finding


def _root(ctx: CheckContext) -> dict:
    if "/" not in ctx.probes:
        ctx.probes["/"] = probe_url(ctx.target_url, "/")
    return ctx.probes["/"]


@register
class CacheControlCheck:
    check_id = "headers.cache_control"
    title = "Cache-Control on document responses"
    spec = CheckSpec(
        check_id="headers.cache_control",
        title="Cache-Control on document responses",
        category="ATHN",
        wstg_ids=["WSTG-ATHN-05"],
        remediation="Send Cache-Control: no-store for sensitive/authenticated documents.",
        verification="Inspect Cache-Control / Pragma on HTML responses.",
    )

    def run(self, ctx: CheckContext) -> Finding:
        probe = _root(ctx)
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(probe.get("detail") or probe.get("error")),
                    affected=ctx.target_url,
                )
            )
        cc = (probe.get("security_headers") or {}).get("cache-control")
        pragma = (probe.get("security_headers") or {}).get("pragma")
        result = evaluate_cache_control(cc, pragma=pragma)
        verdict = result.get("verdict")
        if verdict == "na":
            status, sev = Status.NA, Severity.INFO
        elif verdict == "weak":
            # Public-sample cacheability is informational Fail (not auth-session proof)
            status, sev = Status.FAIL, Severity.LOW
        else:
            status, sev = Status.PASS, Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail="; ".join(result.get("notes") or [str(verdict)]),
                evidence={
                    "verdict": verdict,
                    "cache-control": cc,
                    "pragma": pragma,
                    "directives": result.get("directives"),
                    "limitation": result.get("limitation"),
                },
                affected=probe.get("final_url") or ctx.target_url,
                remediation=self.spec.remediation,
                verification=self.spec.verification,
            )
        )


@register
class SecurityTxtCheck:
    check_id = "config.security_txt"
    title = "security.txt presence"
    spec = CheckSpec(
        check_id="config.security_txt",
        title="security.txt presence",
        category="INFO",
        safe_policy="GET /.well-known/security.txt only",
    )

    def run(self, ctx: CheckContext) -> Finding:
        path = "/.well-known/security.txt"
        probe = probe_url(ctx.target_url, path, max_body_bytes=512)
        ctx.probes[path] = {k: v for k, v in probe.items() if k != "body_snip"}
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.INFO,
                    detail=str(probe.get("detail") or probe.get("error")),
                    affected=ctx.target_url + path,
                )
            )
        status_code = probe.get("status")
        body = (probe.get("body_snip") or "").lower()
        if status_code == 200 and ("contact:" in body or "expires:" in body):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="security.txt present with Contact/Expires",
                    evidence={"status": status_code, "has_contact": "contact:" in body},
                    affected=ctx.target_url + path,
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.NA,
                severity=Severity.INFO,
                detail="security.txt not published (optional disclosure channel)",
                evidence={"status": status_code},
                affected=ctx.target_url + path,
            )
        )


@register
class CorsPreflightCheck:
    check_id = "config.cors_preflight"
    title = "CORS preflight Origin reflection"
    spec = CheckSpec(
        check_id="config.cors_preflight",
        title="CORS preflight Origin reflection",
        category="CLNT",
        safe_policy="OPTIONS with synthetic Origin only",
    )

    def run(self, ctx: CheckContext) -> Finding:
        origin = "https://security-coach-cors-probe.example"
        url = ctx.target_url.rstrip("/") + "/"
        resp = scoped_request(
            url,
            method="OPTIONS",
            headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
            max_body_bytes=0,
            allow_methods=("OPTIONS",),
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
        acao = (resp.get("security_headers") or {}).get("access-control-allow-origin")
        if acao is None:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="No ACAO on OPTIONS preflight",
                    evidence={"status": resp.get("status")},
                    affected=url,
                )
            )
        if acao.strip() == "*" or acao.strip() == origin:
            # Reflecting arbitrary Origin is Fail; * already covered elsewhere
            sev = Severity.HIGH if acao.strip() == origin else Severity.MEDIUM
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=sev,
                    detail="Preflight ACAO reflects probe Origin or uses *",
                    evidence={"acao": acao, "probe_origin": origin},
                    affected=url,
                    remediation="Allow-list trusted Origins; never reflect arbitrary Origin.",
                    verification="OPTIONS with foreign Origin must not echo that Origin.",
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail="Preflight did not reflect arbitrary Origin",
                evidence={"acao": acao},
                affected=url,
            )
        )


@register
class StackTraceLeakCheck:
    check_id = "errh.stack_trace_leak"
    title = "Verbose error / stack-trace markers"
    spec = CheckSpec(
        check_id="errh.stack_trace_leak",
        title="Verbose error / stack-trace markers",
        category="ERRH",
        checklist_ids=[12],
        wstg_ids=["WSTG-ERRH-01"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        path = "/security-coach-no-such-path-404"
        probe = probe_url(ctx.target_url, path, max_body_bytes=1024)
        ctx.probes[path] = {k: v for k, v in probe.items() if k != "body_snip"}
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(probe.get("detail") or probe.get("error")),
                    affected=ctx.target_url + path,
                )
            )
        body = (probe.get("body_snip") or "").lower()
        markers = [
            m
            for m in (
                "traceback (most recent call last)",
                "stack trace",
                "at com.",
                "exception in thread",
                "django.core.exceptions",
                "werkzeug.debug",
                "werkzeug",
                "sqlalchemy.exc",
                "ora-",
                "pg::",
                "mysql error",
                "odbc sql server driver",
                "system.nullreferenceexception",
                "fatal error:",
                "x-debug-token",
                "/var/www/",
                "/home/",
                "c:\\users\\",
            )
            if m in body
        ]
        if markers:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    detail="Error response contains framework/stack markers",
                    evidence={"status": probe.get("status"), "markers": markers},
                    affected=ctx.target_url + path,
                    remediation="Return generic client errors; keep stack traces server-side only.",
                    verification="404/5xx bodies must not include stack frames or SQL errors.",
                )
            )
        # PASS means no markers on this probe path — not proof that all error surfaces are clean.
        root = _root(ctx)
        root_body = (root.get("body_snip") or "") if root.get("ok") else ""
        spa_like = bool(root_body) and body and root_body[:200] == (probe.get("body_snip") or "")[:200]
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail=(
                    "No stack-trace markers on benign 404 probe"
                    + (" (response resembles site shell / SPA soft-404)" if spa_like else "")
                ),
                evidence={
                    "status": probe.get("status"),
                    "spa_like_shell": spa_like,
                    "limitation": "Single-path sample; API/5xx surfaces not probed",
                },
                affected=ctx.target_url + path,
            )
        )


@register
class MixedContentHintCheck:
    check_id = "crypt.mixed_content_hint"
    title = "Mixed content hint (HTTP assets on HTTPS page)"
    spec = CheckSpec(
        check_id="crypt.mixed_content_hint",
        title="Mixed content hint",
        category="CRYP",
    )

    def run(self, ctx: CheckContext) -> Finding:
        if urlparse(ctx.target_url).scheme != "https":
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="Mixed-content check applies to HTTPS pages only",
                    affected=ctx.target_url,
                )
            )
        probe = _root(ctx)
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(probe.get("detail") or probe.get("error")),
                    affected=ctx.target_url,
                )
            )
        body = probe.get("body_snip") or ""
        hits = re.findall(r"(?:src|href)=[\"'](http://[^\"']+)[\"']", body, flags=re.I)
        if hits:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    detail=f"Found {len(hits)} cleartext http:// asset reference(s) in HTML sample",
                    evidence={"count": len(hits), "examples": hits[:3]},
                    affected=probe.get("final_url") or ctx.target_url,
                    remediation="Serve all assets over HTTPS; use protocol-relative or https:// URLs.",
                    verification="View-source should not reference http:// scripts/styles/images.",
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail="No http:// asset references in sampled HTML",
                evidence={"sampled_bytes": probe.get("body_bytes_read")},
                affected=probe.get("final_url") or ctx.target_url,
            )
        )


@register
class OpenIdDiscoveryCheck:
    check_id = "recon.well_known_openid"
    title = "OpenID discovery document exposure"
    spec = CheckSpec(
        check_id="recon.well_known_openid",
        title="OpenID discovery document",
        category="ATHN",
        execution_mode=ExecutionMode.AUTOMATED,
    )

    def run(self, ctx: CheckContext) -> Finding:
        path = "/.well-known/openid-configuration"
        probe = probe_url(ctx.target_url, path, max_body_bytes=512)
        ctx.probes[path] = {k: v for k, v in probe.items() if k != "body_snip"}
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.INFO,
                    detail=str(probe.get("detail") or probe.get("error")),
                    affected=ctx.target_url + path,
                )
            )
        body = (probe.get("body_snip") or "").lower()
        if probe.get("status") == 200 and "issuer" in body:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="OIDC discovery document present (informational — review exposure)",
                    evidence={"status": 200, "has_issuer": True},
                    affected=ctx.target_url + path,
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.NA,
                severity=Severity.INFO,
                detail="No OIDC discovery document at well-known path",
                evidence={"status": probe.get("status")},
                affected=ctx.target_url + path,
            )
        )
