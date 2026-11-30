"""Authorized reconnaissance — non-destructive path and fingerprint probes."""

from __future__ import annotations

from urllib.parse import urlparse

from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import probe_url
from ._meta import map_for
from .base import CheckContext, CheckSpec, register


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    return finding


# Bounded, non-destructive candidate paths (GET only).
_SENSITIVE_PATHS = (
    "/.git/HEAD",
    "/.svn/entries",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/dump.sql",
    "/phpinfo.php",
    "/server-status",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/admin",
    "/administrator",
    "/wp-admin/",
    "/config.json",
    "/web.config",
)


@register
class TechFingerprintCheck:
    check_id = "recon.fingerprint"
    title = "Technology fingerprint (headers/body signals)"
    spec = CheckSpec(
        check_id="recon.fingerprint",
        title="Technology fingerprint (headers/body signals)",
        execution_mode=ExecutionMode.AUTOMATED,
        checklist_ids=[65],
        wstg_ids=["WSTG-INFO-02", "WSTG-INFO-08"],
        expected_evidence=["server", "x-powered-by", "body markers"],
        default_severity=Severity.INFO,
        category="INFO",
        remediation="Minimize identifying headers; keep frameworks patched.",
        verification="Re-probe / and confirm reduced fingerprint headers.",
    )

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
                    severity=Severity.LOW,
                    detail=str(root.get("detail") or root.get("error")),
                    evidence=root,
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=ctx.target_url,
                )
            )
        headers = root.get("security_headers") or {}
        body = (root.get("body_snip") or "").lower()
        signals = {
            "server": headers.get("server"),
            "x-powered-by": headers.get("x-powered-by"),
        }
        # Lightweight body markers (informational only)
        markers = [
            name
            for name, token in (
                ("wordpress", "wp-content"),
                ("django", "csrfmiddlewaretoken"),
                ("rails", "rails"),
                ("next", "__next"),
                ("angular", "ng-version"),
                ("react", "data-reactroot"),
            )
            if token in body
        ]
        exposed = bool(signals.get("server")) or bool(markers)
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.FAIL if exposed else Status.PASS,
                severity=Severity.INFO,
                detail=(
                    "Server/framework signals observed"
                    if exposed
                    else "No obvious server/framework fingerprint in sampled response"
                ),
                evidence={"signals": signals, "body_markers": markers, "status": root.get("status")},
                checklist_ids=[65],
                wstg_ids=["WSTG-INFO-02", "WSTG-INFO-08"],
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=ctx.target_url + "/",
                remediation=self.spec.remediation,
                verification=self.spec.verification,
            )
        )


@register
class SensitivePathCheck:
    check_id = "recon.sensitive_paths"
    title = "Sensitive / backup path exposure"
    spec = CheckSpec(
        check_id="recon.sensitive_paths",
        title="Sensitive / backup path exposure",
        execution_mode=ExecutionMode.AUTOMATED,
        checklist_ids=[2, 10, 65],
        wstg_ids=["WSTG-CONF-03", "WSTG-INFO-05", "WSTG-CONF-04"],
        expected_evidence=["path", "status"],
        default_severity=Severity.HIGH,
        category="CONF",
        permissions=["authorized_scope"],
        remediation="Remove or block public access to backups, VCS metadata, and admin/debug endpoints.",
        verification="Re-request flagged paths and expect 401/403/404 without sensitive bodies.",
    )

    def run(self, ctx: CheckContext) -> Finding:
        from .eval_policy import redact_body_markers

        hits: list[dict] = []
        for path in _SENSITIVE_PATHS:
            # Tiny GET only — never retain raw bodies in evidence
            probe = probe_url(ctx.target_url, path, max_body_bytes=256)
            markers = redact_body_markers(probe.get("body_snip") or "")
            ctx.probes[path] = {
                k: v
                for k, v in probe.items()
                if k != "body_snip"
            }
            if not probe.get("ok"):
                continue
            status = probe.get("status")
            if status == 200:
                vcs = "git_ref" in markers["secret_markers"]
                secretish = bool(markers["secret_markers"]) and not markers["looks_html"]
                if vcs or secretish or (not markers["looks_html"] and markers["length"] > 20):
                    hits.append(
                        {
                            "path": path,
                            "status": status,
                            "reason": "interesting_200",
                            "markers": markers["secret_markers"],
                        }
                    )
                elif path.rstrip("/").endswith(("admin", "administrator", "wp-admin")):
                    hits.append({"path": path, "status": status, "reason": "admin_surface"})
            elif status in (401, 403) and "admin" in path:
                hits.append({"path": path, "status": status, "reason": "admin_auth_required"})

        interesting = [h for h in hits if h["reason"] in ("interesting_200", "admin_surface")]
        if interesting:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    detail=f"{len(interesting)} sensitive path(s) returned concerning responses",
                    evidence={"hits": hits},
                    checklist_ids=[2, 10, 65],
                    wstg_ids=["WSTG-CONF-03", "WSTG-INFO-05", "WSTG-CONF-04"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=", ".join(h["path"] for h in interesting[:8]),
                    remediation=self.spec.remediation,
                    verification=self.spec.verification,
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail="No concerning 200 responses on bounded sensitive-path list",
                evidence={"hits": hits, "probed": list(_SENSITIVE_PATHS)},
                checklist_ids=[2, 10, 65],
                wstg_ids=["WSTG-CONF-03", "WSTG-INFO-05"],
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=ctx.target_url,
                remediation=self.spec.remediation,
                verification=self.spec.verification,
            )
        )


@register
class RobotsSitemapCheck:
    check_id = "recon.metafiles"
    title = "Metafiles (robots.txt / sitemap) exposure review"
    spec = CheckSpec(
        check_id="recon.metafiles",
        title="Metafiles (robots.txt / sitemap) exposure review",
        execution_mode=ExecutionMode.AUTOMATED,
        checklist_ids=[65],
        wstg_ids=["WSTG-INFO-03"],
        category="INFO",
        default_severity=Severity.LOW,
        remediation="Avoid listing sensitive paths in robots.txt; prefer authz over obscurity.",
        verification="Review robots.txt for admin/backup/internal paths.",
    )

    def run(self, ctx: CheckContext) -> Finding:
        robots = probe_url(ctx.target_url, "/robots.txt")
        sitemap = probe_url(ctx.target_url, "/sitemap.xml")
        ctx.probes["/robots.txt"] = robots
        ctx.probes["/sitemap.xml"] = sitemap
        body = (robots.get("body_snip") or "").lower() if robots.get("ok") else ""
        sensitive_tokens = ("admin", "backup", "private", ".env", "config", "debug", "internal")
        leaked = [t for t in sensitive_tokens if t in body]
        if robots.get("ok") and robots.get("status") == 200 and leaked:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.LOW,
                    detail="robots.txt references potentially sensitive path tokens",
                    evidence={
                        "robots_status": robots.get("status"),
                        "tokens": leaked,
                        "sitemap_status": sitemap.get("status"),
                    },
                    checklist_ids=[65],
                    wstg_ids=["WSTG-INFO-03"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=urlparse(ctx.target_url).hostname or ctx.target_url,
                    remediation=self.spec.remediation,
                    verification=self.spec.verification,
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS if robots.get("ok") else Status.NA,
                severity=Severity.INFO,
                detail=(
                    "robots.txt present without obvious sensitive tokens"
                    if robots.get("ok") and robots.get("status") == 200
                    else "robots.txt not available or not conclusive"
                ),
                evidence={
                    "robots_status": robots.get("status"),
                    "sitemap_status": sitemap.get("status"),
                },
                checklist_ids=[65],
                wstg_ids=["WSTG-INFO-03"],
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=ctx.target_url,
            )
        )
