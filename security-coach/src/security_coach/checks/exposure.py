"""Exposure checks — minimal evidence, no secret body retention."""

from __future__ import annotations

from ..models import Finding, Severity, Status
from ..probes.http import probe_url
from .base import CheckContext, register
from .eval_policy import redact_body_markers, server_banner_risk
from ._meta import map_for

_MIN_BODY = 256


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    return finding


@register
class EnvLeakCheck:
    check_id = "exposure.env"
    title = "/.env not publicly readable"

    def run(self, ctx: CheckContext) -> Finding:
        # Prefer HEAD (no body); fall back to tiny GET for SPA/env classification.
        head = probe_url(ctx.target_url, "/.env", method="HEAD")
        probe = head
        if head.get("ok") and head.get("status") == 200:
            probe = probe_url(ctx.target_url, "/.env", method="GET", max_body_bytes=_MIN_BODY)
        ctx.probes["/.env"] = {k: v for k, v in probe.items() if k != "body_snip"}
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(probe.get("detail") or probe.get("error")),
                    evidence={"error": probe.get("error"), "status": probe.get("status")},
                    affected=ctx.target_url.rstrip("/") + "/.env",
                )
            )
        status = probe.get("status")
        markers = redact_body_markers(probe.get("body_snip") or "")
        # Drop raw body from retained probe cache
        if "body_snip" in (ctx.probes.get("/.env") or {}):
            del ctx.probes["/.env"]["body_snip"]

        if status in (401, 403, 404, 405):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail=f"/.env returned {status}",
                    evidence={"status": status, "method": "HEAD/GET"},
                    affected=ctx.target_url.rstrip("/") + "/.env",
                )
            )
        if status == 200 and markers["looks_html"] and not markers["secret_markers"]:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="/.env returned HTML (SPA fallback) — not an env file body",
                    evidence={"status": status, "spa_fallback": True, "content_type": probe.get("content_type")},
                    affected=ctx.target_url.rstrip("/") + "/.env",
                )
            )
        if status == 200 and markers["secret_markers"]:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    detail="/.env returned HTTP 200 with secret-like key markers (values not stored)",
                    evidence={
                        "status": status,
                        "secret_markers": markers["secret_markers"],
                        "content_type": probe.get("content_type"),
                        "body_bytes_read": probe.get("body_bytes_read"),
                    },
                    affected=ctx.target_url.rstrip("/") + "/.env",
                    remediation="Deny dotfiles at the edge; never deploy .env into web roots.",
                    verification="GET/HEAD /.env must be 404/403 without env-like bodies.",
                )
            )
        if status == 200:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    detail="/.env returned HTTP 200 (non-HTML); treat as exposure until proven otherwise",
                    evidence={
                        "status": status,
                        "looks_html": markers["looks_html"],
                        "content_type": probe.get("content_type"),
                    },
                    affected=ctx.target_url.rstrip("/") + "/.env",
                )
            )
        # Ambiguous statuses (redirects/5xx/etc.) are not proof of non-exposure.
        detail = f"/.env returned inconclusive status {status}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.NA,
                severity=Severity.INFO,
                detail=detail,
                evidence={
                    "status": status,
                    "na_justification": detail,
                    "reviewer": "security-coach-exposure",
                    "automated_applicability": True,
                },
                affected=ctx.target_url.rstrip("/") + "/.env",
            )
        )


@register
class NoindexCheck:
    check_id = "exposure.noindex"
    title = "Crawl control (noindex / robots)"

    def run(self, ctx: CheckContext) -> Finding:
        """
        Crawl hints are informational — not access control.
        PASS when noindex/Disallow evidence exists; otherwise N/A (not FAIL).
        """
        if "/" not in ctx.probes:
            ctx.probes["/"] = probe_url(ctx.target_url, "/")
        root = ctx.probes["/"]
        robots = probe_url(ctx.target_url, "/robots.txt", max_body_bytes=_MIN_BODY)
        ctx.probes["/robots.txt"] = {k: v for k, v in robots.items() if k != "body_snip"}
        if not root.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(root.get("detail") or root.get("error")),
                    evidence={"error": root.get("error")},
                    affected=ctx.target_url,
                )
            )
        xrobots = ((root.get("security_headers") or {}).get("x-robots-tag") or "").lower()
        robots_body = (robots.get("body_snip") or "").lower() if robots.get("ok") else ""
        if "noindex" in xrobots or "none" in xrobots:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="X-Robots-Tag signals noindex (crawl hint only — not authz)",
                    evidence={"x-robots-tag": xrobots},
                    affected=root.get("final_url") or ctx.target_url,
                )
            )
        if robots.get("ok") and robots.get("status") == 200 and "disallow:" in robots_body:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="robots.txt present with Disallow rules (informational)",
                    evidence={"robots_status": robots.get("status"), "has_disallow": True},
                    affected=ctx.target_url.rstrip("/") + "/robots.txt",
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.NA,
                severity=Severity.INFO,
                detail=(
                    "No crawl-control hints observed. This is not an access-control failure — "
                    "use authz for private surfaces; optional noindex for staging."
                ),
                evidence={
                    "x-robots-tag": xrobots or None,
                    "robots_status": robots.get("status"),
                },
                affected=ctx.target_url,
            )
        )


@register
class ServerHeaderCheck:
    check_id = "exposure.server_header"
    title = "Server header fingerprint (informational)"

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
                    severity=Severity.INFO,
                    detail=str(root.get("detail") or root.get("error")),
                    evidence={"error": root.get("error")},
                    affected=ctx.target_url,
                )
            )
        server = (root.get("security_headers") or {}).get("server")
        result = server_banner_risk(server)
        if result["verdict"] == "fail":
            status, sev = Status.FAIL, Severity.LOW
        else:
            status, sev = Status.PASS, Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail=result["detail"],
                evidence={"server": result.get("server"), "informational": result.get("informational", False)},
                affected=root.get("final_url") or ctx.target_url,
                remediation="Omit or genericize Server / X-Powered-By; avoid version banners.",
                verification="Confirm Server header absent or non-versioned.",
            )
        )
