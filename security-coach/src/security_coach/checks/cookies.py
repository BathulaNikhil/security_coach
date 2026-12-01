"""Cookie attribute checks — session-aware, HTTPS context aware."""

from __future__ import annotations

from urllib.parse import urlparse

from ..models import Finding, Severity, Status
from ..probes.http import probe_url
from .base import CheckContext, register
from .eval_policy import evaluate_set_cookie
from ._meta import map_for


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    return finding


@register
class CookieFlagsCheck:
    check_id = "cookies.flags"
    title = "Set-Cookie Secure and HttpOnly"

    def run(self, ctx: CheckContext) -> Finding:
        if "/" not in ctx.probes:
            ctx.probes["/"] = probe_url(ctx.target_url, "/")
        root = ctx.probes["/"]
        if not root.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(root.get("detail") or root.get("error")),
                    evidence={"error": root.get("error")},
                    affected=ctx.target_url,
                )
            )
        raw = (root.get("security_headers") or {}).get("set-cookie")
        if not raw:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="No Set-Cookie on probed response",
                    evidence={"status": root.get("status")},
                    affected=root.get("final_url") or ctx.target_url,
                )
            )
        https = urlparse(ctx.target_url).scheme == "https"
        result = evaluate_set_cookie(raw, https=https)
        if result["verdict"] == "na":
            status, sev = Status.NA, Severity.INFO
        elif result["verdict"] == "fail":
            status, sev = Status.FAIL, Severity.HIGH
        else:
            status, sev = Status.PASS, Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail=result["detail"],
                evidence={
                    "https": https,
                    "reviewed": result.get("reviewed"),
                    "issues": result.get("issues"),
                    "cookies": result.get("cookies"),
                    "limitation": result.get("limitation"),
                    "set_cookie_names_only": True,
                },
                affected=root.get("final_url") or ctx.target_url,
                remediation="Session cookies: HttpOnly; Secure on HTTPS; SameSite=Lax or Strict.",
                verification="Inspect Set-Cookie attributes after login on HTTPS.",
            )
        )
