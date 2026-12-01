"""Authorized reconnaissance — non-destructive path and fingerprint probes."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import probe_url
from ._meta import map_for
from .base import CheckContext, CheckSpec, register

_ADMIN_BODY_MARKERS = re.compile(
    r"(wp-login|wordpress|wp-admin|joomla|drupal|phpmyadmin|admin\s*login|"
    r"sign\s*in\s*to\s*(admin|dashboard)|dashboard\s*login)",
    re.I,
)
_SPA_CANARY = "/__security_coach_spa_canary__"


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    return finding


# Bounded, non-destructive candidate paths (GET only). No recursive crawling.
_SENSITIVE_PATHS = (
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    "/.env",
    "/.DS_Store",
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
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/graphql",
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
        # Lightweight body markers with confidence (informational only)
        marker_hits: list[dict] = []
        for name, token, confidence in (
            ("wordpress", "wp-content", "medium"),
            ("django", "csrfmiddlewaretoken", "high"),
            ("rails", "data-turbo", "medium"),
            ("next", "__next", "medium"),
            ("angular", "ng-version", "high"),
            ("react", "data-reactroot", "medium"),
        ):
            if token in body:
                marker_hits.append({"name": name, "token": token, "confidence": confidence})
        versioned_banner = bool(
            signals.get("server") and re.search(r"\d+\.\d+", str(signals.get("server") or ""))
        )
        fingerprints = []
        if signals.get("server"):
            fingerprints.append(
                {
                    "kind": "server_header",
                    "value": signals["server"],
                    "confidence": "high" if versioned_banner else "low",
                    "note": "Banner alone is not a framework version claim"
                    if not versioned_banner
                    else "Versioned Server banner increases fingerprint risk",
                }
            )
        for m in marker_hits:
            fingerprints.append(
                {
                    "kind": "body_marker",
                    "name": m["name"],
                    "confidence": m["confidence"],
                    "evidence_token": m["token"],
                }
            )
        exposed = bool(fingerprints)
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
                evidence={
                    "signals": signals,
                    "body_markers": [m["name"] for m in marker_hits],
                    "fingerprints": fingerprints,
                    "status": root.get("status"),
                    "limitation": "Weak banner hints do not claim a specific framework version",
                },
                checklist_ids=[65],
                wstg_ids=["WSTG-INFO-02", "WSTG-INFO-08"],
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=ctx.target_url + "/",
                remediation=self.spec.remediation,
                verification=self.spec.verification,
            )
        )


def _body_fingerprint(body_snip: str | None) -> str | None:
    raw = body_snip or ""
    if not raw:
        return None
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


def _is_admin_like_path(path: str) -> bool:
    p = path.rstrip("/").lower()
    return p.endswith(("admin", "administrator", "wp-admin"))


@register
class SensitivePathCheck:
    check_id = "recon.sensitive_paths"
    title = "Sensitive / backup path exposure"
    spec = CheckSpec(
        check_id="recon.sensitive_paths",
        title="Sensitive / backup path exposure",
        execution_mode=ExecutionMode.AUTOMATED,
        checklist_ids=[2, 10, 65],
        wstg_ids=["WSTG-CONF-03"],
        expected_evidence=["path", "status"],
        default_severity=Severity.HIGH,
        category="CONF",
        permissions=["authorized_scope"],
        remediation="Remove or block public access to backups, VCS metadata, and admin/debug endpoints.",
        verification="Re-request flagged paths and expect 401/403/404 without sensitive bodies.",
    )

    def run(self, ctx: CheckContext) -> Finding:
        from .eval_policy import redact_body_markers

        # SPA / soft-404 baseline: root + canary must share the same HTML shell to classify
        # admin 200s as client-router fallbacks (not live admin panels).
        baseline_fps: set[str] = set()
        spa_baseline_note: dict = {"baselines": []}
        for base_path in ("/", _SPA_CANARY):
            base_probe = probe_url(ctx.target_url, base_path, max_body_bytes=512)
            base_markers = redact_body_markers(base_probe.get("body_snip") or "")
            fp = _body_fingerprint(base_probe.get("body_snip"))
            spa_baseline_note["baselines"].append(
                {
                    "path": base_path,
                    "status": base_probe.get("status"),
                    "looks_html": base_markers.get("looks_html"),
                    "fp": fp,
                }
            )
            if (
                base_probe.get("ok")
                and base_probe.get("status") == 200
                and base_markers.get("looks_html")
                and fp
            ):
                baseline_fps.add(fp)

        hits: list[dict] = []
        spa_soft: list[dict] = []
        unclear: list[dict] = []

        for path in _SENSITIVE_PATHS:
            # Tiny GET only — never retain raw bodies in evidence
            probe = probe_url(ctx.target_url, path, max_body_bytes=512)
            markers = redact_body_markers(probe.get("body_snip") or "")
            fp = _body_fingerprint(probe.get("body_snip"))
            ctx.probes[path] = {k: v for k, v in probe.items() if k != "body_snip"}
            if not probe.get("ok"):
                continue
            status = probe.get("status")
            body = probe.get("body_snip") or ""
            admin_markers = sorted(set(_ADMIN_BODY_MARKERS.findall(body)))[:8]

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
                            "fp": fp,
                        }
                    )
                    continue

                if _is_admin_like_path(path):
                    # Distinct admin UI markers → confirmed surface
                    if admin_markers:
                        hits.append(
                            {
                                "path": path,
                                "status": status,
                                "reason": "admin_surface",
                                "admin_markers": admin_markers,
                                "fp": fp,
                            }
                        )
                        continue
                    # Same HTML shell as root/canary → SPA soft-404, not admin exposure
                    if markers.get("looks_html") and fp and fp in baseline_fps:
                        spa_soft.append(
                            {
                                "path": path,
                                "status": status,
                                "reason": "spa_soft_404",
                                "fp": fp,
                            }
                        )
                        continue
                    # HTML 200 that does not match SPA baseline and has no admin markers
                    if markers.get("looks_html"):
                        unclear.append(
                            {
                                "path": path,
                                "status": status,
                                "reason": "admin_html_unconfirmed",
                                "fp": fp,
                            }
                        )
                        continue
                    hits.append({"path": path, "status": status, "reason": "admin_surface", "fp": fp})
            elif status in (401, 403) and "admin" in path:
                hits.append({"path": path, "status": status, "reason": "admin_auth_required"})

        interesting = [h for h in hits if h["reason"] in ("interesting_200", "admin_surface")]
        evidence = {
            "hits": hits,
            "spa_soft_404": spa_soft,
            "unconfirmed_admin_html": unclear,
            "spa_baseline": spa_baseline_note,
            "probed": list(_SENSITIVE_PATHS),
        }

        if interesting:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    detail=f"{len(interesting)} sensitive path(s) returned concerning responses",
                    evidence=evidence,
                    checklist_ids=[2, 10, 65],
                    wstg_ids=["WSTG-CONF-03"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=", ".join(h["path"] for h in interesting[:8]),
                    remediation=self.spec.remediation,
                    verification=self.spec.verification,
                )
            )
        if unclear:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.MANUAL,
                    severity=Severity.MEDIUM,
                    detail=(
                        f"{len(unclear)} admin-like path(s) returned HTML 200 that did not match "
                        "the SPA soft-404 baseline and lacked clear admin UI markers — confirm manually"
                    ),
                    evidence=evidence,
                    checklist_ids=[2, 10, 65],
                    wstg_ids=["WSTG-CONF-03"],
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=", ".join(h["path"] for h in unclear[:8]),
                    remediation=self.spec.remediation,
                    verification=(
                        "Compare response body/title to a nonsense route; "
                        "confirm whether a real admin UI is present."
                    ),
                )
            )
        detail = "No concerning 200 responses on bounded sensitive-path list"
        if spa_soft:
            detail = (
                f"Admin-like paths returned SPA/soft-404 HTML identical to site shell "
                f"({len(spa_soft)} path(s)); not treated as exposed admin panels"
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail=detail,
                evidence=evidence,
                checklist_ids=[2, 10, 65],
                wstg_ids=["WSTG-CONF-03"],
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
        # PASS only when robots.txt is present (200) without sensitive tokens.
        # Missing/non-200 is N/A — not evidence of secure metafile hygiene.
        if robots.get("ok") and robots.get("status") == 200:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.PASS,
                    severity=Severity.INFO,
                    detail="robots.txt present without obvious sensitive tokens",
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
        detail = "robots.txt not available or not conclusive"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.NA,
                severity=Severity.INFO,
                detail=detail,
                evidence={
                    "robots_status": robots.get("status"),
                    "sitemap_status": sitemap.get("status"),
                    "na_justification": detail,
                    "reviewer": "security-coach-recon",
                    "automated_applicability": True,
                },
                checklist_ids=[65],
                wstg_ids=["WSTG-INFO-03"],
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=ctx.target_url,
            )
        )
