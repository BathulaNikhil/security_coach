"""HTTPS / HSTS checks."""

from __future__ import annotations

from urllib.parse import urlparse

from ..models import Finding, Severity, Status
from ..probes.http import probe_url
from .base import CheckContext, register
from .eval_policy import evaluate_hsts
from ._meta import map_for


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or [])
    finding.wstg_ids = list(meta.get("wstg_ids") or [])
    finding.remediation_id = finding.check_id
    return finding


@register
class HttpsCheck:
    check_id = "transport.https"
    title = "HTTPS in use"

    def run(self, ctx: CheckContext) -> Finding:
        scheme = urlparse(ctx.target_url).scheme
        if scheme == "https":
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="Target URL uses HTTPS",
                    evidence={"scheme": scheme, "url": ctx.target_url},
                    affected=ctx.target_url,
                    remediation="Keep TLS terminated at the edge; redirect HTTP→HTTPS.",
                    verification="Open https:// and confirm no cleartext landing.",
                )
            )
        if scheme == "http":
            # Distinguish cleartext entry vs redirect-to-HTTPS (still Fail for entry URL).
            probe = probe_url(ctx.target_url, "/", method="HEAD")
            ctx.probes["/"] = probe
            loc = None
            if probe.get("ok") and probe.get("status") in (301, 302, 303, 307, 308):
                loc = (probe.get("security_headers") or {}).get("location")
            # Location may not be in security_headers filter — check redirects count / final
            https_redirect = bool(
                (probe.get("final_url") or "").startswith("https://")
                or (isinstance(loc, str) and loc.lower().startswith("https://"))
            )
            detail = (
                "Target URL uses cleartext HTTP (redirect toward HTTPS observed — "
                "entry point still insecure)"
                if https_redirect
                else "Target URL uses cleartext HTTP"
            )
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    detail=detail,
                    evidence={
                        "scheme": scheme,
                        "https_redirect_hint": https_redirect,
                        "status": probe.get("status"),
                        "final_url": probe.get("final_url"),
                    },
                    affected=ctx.target_url,
                    remediation="Force HTTPS at the edge; enable HSTS after HTTPS works everywhere.",
                    verification="http:// should redirect to https://; prefer HSTS.",
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.ERROR,
                severity=Severity.MEDIUM,
                detail="Unknown URL scheme",
                evidence={"scheme": scheme, "url": ctx.target_url},
                affected=ctx.target_url,
            )
        )


@register
class HstsCheck:
    check_id = "transport.hsts"
    title = "Strict-Transport-Security header"

    def run(self, ctx: CheckContext) -> Finding:
        scheme = urlparse(ctx.target_url).scheme
        if scheme != "https":
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="HSTS only evaluated on HTTPS targets",
                    evidence={"scheme": scheme},
                )
            )
        probe = ctx.probes.get("/") or probe_url(ctx.target_url, "/")
        ctx.probes["/"] = probe
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=probe.get("detail") or probe.get("error") or "probe failed",
                    evidence=probe,
                )
            )
        hsts = (probe.get("security_headers") or {}).get("strict-transport-security")
        result = evaluate_hsts(hsts)
        verdict = result.get("verdict")
        if verdict == "pass":
            status, sev = Status.PASS, Severity.INFO
            detail = "; ".join(result.get("notes") or ["HSTS purposeful"])
        elif verdict in ("weak", "malformed", "missing"):
            status, sev = Status.FAIL, Severity.MEDIUM
            detail = "; ".join(result.get("notes") or [str(verdict)])
        else:
            status, sev = Status.FAIL, Severity.MEDIUM
            detail = "; ".join(result.get("notes") or ["HSTS evaluation failed"])
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail=detail,
                evidence={
                    "verdict": verdict,
                    "max_age": result.get("max_age"),
                    "include_subdomains": result.get("include_subdomains"),
                    "preload": result.get("preload"),
                    "notes": result.get("notes"),
                    "limitation": result.get("limitation"),
                    "status": probe.get("status"),
                },
                affected=probe.get("final_url") or ctx.target_url,
                remediation=(
                    "Set Strict-Transport-Security with max-age>=15552000 and "
                    "includeSubDomains once HTTPS is universal."
                ),
                verification="Confirm HSTS directives on the HTTPS document response.",
            )
        )
