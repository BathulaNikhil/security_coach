"""Security response header checks — meaningful evaluation, not presence-only."""

from __future__ import annotations

from ..models import Finding, Severity, Status
from ..probes.http import probe_url
from .base import CheckContext, register
from .eval_policy import (
    clickjacking_defense,
    evaluate_coep,
    evaluate_coop,
    evaluate_corp,
    evaluate_cors,
    evaluate_csp,
    evaluate_permissions_policy,
    evaluate_referrer_policy,
)
from ._meta import map_for


def _policy_finding(
    check_id: str,
    title: str,
    ctx: CheckContext,
    header_key: str,
    result: dict,
    *,
    severity_on_fail: Severity = Severity.LOW,
    remediation: str = "",
    verification: str = "",
) -> Finding:
    probe = _root(ctx)
    if not probe.get("ok"):
        return _enrich(
            Finding(
                check_id=check_id,
                title=title,
                status=Status.ERROR,
                severity=Severity.MEDIUM,
                detail=str(probe.get("detail") or probe.get("error")),
                evidence={"error": probe.get("error"), "detail": probe.get("detail")},
                affected=ctx.target_url,
            )
        )
    verdict = result.get("verdict")
    if verdict == "pass":
        status, sev = Status.PASS, Severity.INFO
    elif verdict == "missing":
        status, sev = Status.FAIL, severity_on_fail
    elif verdict in ("weak", "malformed"):
        status, sev = Status.FAIL, severity_on_fail
    else:
        status, sev = Status.FAIL, severity_on_fail
    return _enrich(
        Finding(
            check_id=check_id,
            title=title,
            status=status,
            severity=sev,
            detail="; ".join(result.get("notes") or [str(verdict)]),
            evidence={
                "verdict": verdict,
                "header": header_key,
                "notes": result.get("notes"),
                "raw": result.get("raw"),
                "tokens": result.get("tokens"),
                "limitation": result.get("limitation"),
                "status": probe.get("status"),
            },
            affected=probe.get("final_url") or ctx.target_url,
            remediation=remediation or None,
            verification=verification or None,
        )
    )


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


def _header_present_check(
    check_id: str,
    title: str,
    header: str,
    ctx: CheckContext,
    *,
    severity_on_fail: Severity = Severity.MEDIUM,
) -> Finding:
    probe = _root(ctx)
    if not probe.get("ok"):
        return _enrich(
            Finding(
                check_id=check_id,
                title=title,
                status=Status.ERROR,
                severity=Severity.MEDIUM,
                detail=str(probe.get("detail") or probe.get("error")),
                evidence={"error": probe.get("error"), "detail": probe.get("detail")},
                affected=ctx.target_url,
            )
        )
    headers = probe.get("security_headers") or {}
    val = headers.get(header)
    if val:
        return _enrich(
            Finding(
                check_id=check_id,
                title=title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail=f"{header} present",
                evidence={header: val, "status": probe.get("status")},
                affected=probe.get("final_url") or ctx.target_url,
            )
        )
    return _enrich(
        Finding(
            check_id=check_id,
            title=title,
            status=Status.FAIL,
            severity=severity_on_fail,
            detail=f"Missing {header}",
            evidence={"status": probe.get("status")},
            affected=probe.get("final_url") or ctx.target_url,
        )
    )


@register
class CspCheck:
    check_id = "headers.csp"
    title = "Content-Security-Policy"

    def run(self, ctx: CheckContext) -> Finding:
        probe = _root(ctx)
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(probe.get("detail") or probe.get("error")),
                    evidence={"error": probe.get("error")},
                    affected=ctx.target_url,
                )
            )
        csp = (probe.get("security_headers") or {}).get("content-security-policy")
        result = evaluate_csp(csp)
        if result["verdict"] == "pass":
            status, sev = Status.PASS, Severity.INFO
        elif result["verdict"] == "weak":
            status, sev = Status.FAIL, Severity.MEDIUM
        else:
            status, sev = Status.FAIL, Severity.MEDIUM
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail="; ".join(result.get("notes") or [result.get("reason", "")]),
                evidence={
                    "verdict": result["verdict"],
                    "notes": result.get("notes"),
                    "policy_present": bool(csp),
                },
                affected=probe.get("final_url") or ctx.target_url,
                remediation="Set a purposeful CSP with default-src/script-src; avoid * and bare unsafe-inline.",
                verification="Re-check Content-Security-Policy for restrictive script/default sources.",
            )
        )


@register
class XfoCheck:
    check_id = "headers.xfo"
    title = "X-Frame-Options / CSP frame-ancestors"

    def run(self, ctx: CheckContext) -> Finding:
        probe = _root(ctx)
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(probe.get("detail") or probe.get("error")),
                    evidence={"error": probe.get("error")},
                    affected=ctx.target_url,
                )
            )
        result = clickjacking_defense(probe.get("security_headers") or {})
        if result["verdict"] == "pass":
            status, sev = Status.PASS, Severity.INFO
        elif result["verdict"] == "weak":
            status, sev = Status.FAIL, Severity.LOW
        else:
            status, sev = Status.FAIL, Severity.MEDIUM
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail=result["detail"],
                evidence=result,
                affected=probe.get("final_url") or ctx.target_url,
                remediation="Set X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors 'none'.",
                verification="Confirm XFO or frame-ancestors on document responses.",
            )
        )


@register
class NosniffCheck:
    check_id = "headers.nosniff"
    title = "X-Content-Type-Options nosniff"

    def run(self, ctx: CheckContext) -> Finding:
        probe = _root(ctx)
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(probe.get("detail") or probe.get("error")),
                    evidence={"error": probe.get("error")},
                    affected=ctx.target_url,
                )
            )
        val = (probe.get("security_headers") or {}).get("x-content-type-options", "")
        ok = val.lower() == "nosniff"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS if ok else Status.FAIL,
                severity=Severity.INFO if ok else Severity.LOW,
                detail="nosniff set" if ok else "X-Content-Type-Options is not nosniff",
                evidence={"x-content-type-options": val or None},
                affected=probe.get("final_url") or ctx.target_url,
            )
        )


@register
class ReferrerPolicyCheck:
    check_id = "headers.referrer_policy"
    title = "Referrer-Policy"

    def run(self, ctx: CheckContext) -> Finding:
        val = (_root(ctx).get("security_headers") or {}).get("referrer-policy")
        return _policy_finding(
            self.check_id,
            self.title,
            ctx,
            "referrer-policy",
            evaluate_referrer_policy(val),
            severity_on_fail=Severity.LOW,
            remediation="Set Referrer-Policy to a restrictive value (e.g. strict-origin-when-cross-origin).",
            verification="Confirm Referrer-Policy token on document responses.",
        )


@register
class PermissionsPolicyCheck:
    check_id = "headers.permissions_policy"
    title = "Permissions-Policy"

    def run(self, ctx: CheckContext) -> Finding:
        val = (_root(ctx).get("security_headers") or {}).get("permissions-policy")
        return _policy_finding(
            self.check_id,
            self.title,
            ctx,
            "permissions-policy",
            evaluate_permissions_policy(val),
            severity_on_fail=Severity.LOW,
            remediation="Declare Permissions-Policy feature restrictions for camera/mic/geolocation/etc.",
            verification="Confirm feature directives parse and are not wildcard-open.",
        )


@register
class CoopCheck:
    check_id = "headers.coop"
    title = "Cross-Origin-Opener-Policy"

    def run(self, ctx: CheckContext) -> Finding:
        val = (_root(ctx).get("security_headers") or {}).get("cross-origin-opener-policy")
        return _policy_finding(
            self.check_id,
            self.title,
            ctx,
            "cross-origin-opener-policy",
            evaluate_coop(val),
            severity_on_fail=Severity.LOW,
            remediation="Set Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups).",
            verification="Header value check only — not a full XS-Leak suite.",
        )


@register
class CorpCheck:
    check_id = "headers.corp"
    title = "Cross-Origin-Resource-Policy"

    def run(self, ctx: CheckContext) -> Finding:
        val = (_root(ctx).get("security_headers") or {}).get("cross-origin-resource-policy")
        return _policy_finding(
            self.check_id,
            self.title,
            ctx,
            "cross-origin-resource-policy",
            evaluate_corp(val),
            severity_on_fail=Severity.LOW,
            remediation="Set Cross-Origin-Resource-Policy: same-origin or same-site as appropriate.",
            verification="Header value check only — not a full XS-Leak suite.",
        )


@register
class CoepCheck:
    check_id = "headers.coep"
    title = "Cross-Origin-Embedder-Policy"

    def run(self, ctx: CheckContext) -> Finding:
        """COEP is optional for most apps — missing → N/A, weak/malformed → Fail."""
        probe = _root(ctx)
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(probe.get("detail") or probe.get("error")),
                    evidence={"error": probe.get("error")},
                    affected=ctx.target_url,
                )
            )
        val = (probe.get("security_headers") or {}).get("cross-origin-embedder-policy")
        result = evaluate_coep(val)
        verdict = result.get("verdict")
        if verdict == "missing":
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="COEP absent (optional unless cross-origin isolation is required)",
                    evidence={
                        "verdict": "missing",
                        "notes": result.get("notes"),
                        "limitation": "Missing COEP is not a critical finding for typical apps",
                    },
                    affected=probe.get("final_url") or ctx.target_url,
                )
            )
        if verdict == "pass":
            status, sev = Status.PASS, Severity.INFO
        else:
            status, sev = Status.FAIL, Severity.LOW
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail="; ".join(result.get("notes") or [str(verdict)]),
                evidence={"verdict": verdict, "raw": result.get("raw"), "notes": result.get("notes")},
                affected=probe.get("final_url") or ctx.target_url,
                remediation="Set Cross-Origin-Embedder-Policy: require-corp when isolation is required.",
                verification="Optional header — value check only when present.",
            )
        )


@register
class CorsWildcardCheck:
    check_id = "headers.cors_wildcard"
    title = "CORS Access-Control-Allow-Origin not *"

    def run(self, ctx: CheckContext) -> Finding:
        probe = _root(ctx)
        if not probe.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(probe.get("detail") or probe.get("error")),
                    evidence={"error": probe.get("error")},
                    affected=ctx.target_url,
                )
            )
        headers = probe.get("security_headers") or {}
        has_cookie = bool(headers.get("set-cookie"))
        result = evaluate_cors(headers, set_cookie_present=has_cookie)
        if result["verdict"] == "na":
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail=result["detail"],
                    evidence={"status": probe.get("status")},
                    affected=probe.get("final_url") or ctx.target_url,
                )
            )
        if result["verdict"] == "fail":
            sev = Severity.HIGH if result.get("severity") == "high" else Severity.MEDIUM
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.FAIL,
                    severity=sev,
                    detail=result["detail"],
                    evidence={
                        "acao": result.get("acao"),
                        "acac": result.get("acac"),
                        "set_cookie_present": has_cookie,
                    },
                    affected=probe.get("final_url") or ctx.target_url,
                    remediation="Reflect allow-listed origins only; never * with credentials.",
                    verification="Confirm ACAO is an explicit origin, not *.",
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail=result["detail"],
                evidence={"acao": result.get("acao"), "acac": result.get("acac")},
                affected=probe.get("final_url") or ctx.target_url,
            )
        )
