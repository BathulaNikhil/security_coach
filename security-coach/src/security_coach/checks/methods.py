"""HTTP methods discovery — OPTIONS/TRACE safety checks."""

from __future__ import annotations

from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request

from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import _open_pinned, _pick_pinned_ip
from ..scope import assert_in_scope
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
        decision = assert_in_scope(base)
        pinned = _pick_pinned_ip(decision.allowed_ips)
        results: dict[str, Any] = {}

        for method in ("OPTIONS", "TRACE"):
            req = Request(
                base,
                method=method,
                headers={"User-Agent": "security-coach/0.1 (authorized-assessment)"},
            )
            try:
                with _open_pinned(req, pinned, 10) as resp:
                    results[method] = {
                        "status": int(getattr(resp, "status", None) or resp.getcode()),
                        "allow": resp.headers.get("Allow"),
                    }
            except HTTPError as exc:
                results[method] = {
                    "status": int(exc.code),
                    "allow": (exc.headers or {}).get("Allow"),
                }
            except URLError as exc:
                results[method] = {"error": str(exc.reason)}
            except Exception as exc:  # noqa: BLE001
                results[method] = {"error": str(exc)}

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
                evidence={**results, "pinned_ip": pinned},
                checklist_ids=[46],
                wstg_ids=["WSTG-CONF-05"],
                execution_mode=ExecutionMode.AUTOMATED.value,
                affected=base,
                remediation=self.spec.remediation,
                verification=self.spec.verification,
            )
        )
