"""HTTP methods discovery — OPTIONS/TRACE via shared scoped_request only."""

from __future__ import annotations

from typing import Any

from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import scoped_request
from ._meta import map_for
from .base import CheckContext, CheckSpec, register


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.check_id
    return finding


@register
class HttpMethodsCheck:
    check_id = "config.http_methods"
    title = "Risky HTTP methods (TRACE/OPTIONS surface)"
    spec = CheckSpec(
        check_id="config.http_methods",
        title="Risky HTTP methods (TRACE/OPTIONS surface)",
        execution_mode=ExecutionMode.AUTOMATED,
        checklist_ids=[46],
        wstg_ids=["WSTG-CONF-05"],
        category="CONF",
        default_severity=Severity.MEDIUM,
        safe_policy="OPTIONS and TRACE only; no body; scoped + pinned host",
        remediation="Disable TRACE; restrict OPTIONS; allow only required methods at the edge.",
        verification="Re-run OPTIONS/TRACE and confirm TRACE is blocked.",
    )

    def run(self, ctx: CheckContext) -> Finding:
        base = ctx.target_url.rstrip("/") + "/"
        results: dict[str, Any] = {}

        for method in ("OPTIONS", "TRACE"):
            resp = scoped_request(
                base,
                method=method,
                max_body_bytes=256,
                allow_methods=("OPTIONS", "TRACE", "GET", "HEAD"),
            )
            if resp.get("ok"):
                results[method] = {
                    "status": resp.get("status"),
                    "allow": (resp.get("security_headers") or {}).get("allow")
                    or resp.get("allow"),
                    "pinned_ip": resp.get("pinned_ip"),
                }
            else:
                # HTTPError-style denial often surfaces as ok=False with status
                results[method] = {
                    "status": resp.get("status"),
                    "error": resp.get("error"),
                    "detail": resp.get("detail"),
                    "pinned_ip": resp.get("pinned_ip"),
                }

        trace = results.get("TRACE") or {}
        trace_status = trace.get("status")
        trace_enabled = isinstance(trace_status, int) and trace_status < 400
        if trace_enabled:
            status, sev, detail = Status.FAIL, Severity.MEDIUM, "TRACE appears enabled"
        else:
            status, sev, detail = Status.PASS, Severity.INFO, "TRACE not enabled or blocked"

        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=status,
                severity=sev,
                detail=detail,
                evidence={**results, "transport": "scoped_request"},
                checklist_ids=[46],
                wstg_ids=["WSTG-CONF-05"],
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=base,
                remediation=self.spec.remediation,
                verification=self.spec.verification,
            )
        )
