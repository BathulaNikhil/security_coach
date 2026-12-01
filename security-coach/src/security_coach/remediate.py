"""Remediation lookup and markdown/terminal reporting."""

from __future__ import annotations

from typing import Any

from .catalog import load_remediation
from .models import Assessment, Finding, Status


def remediation_for(check_id: str) -> dict[str, Any] | None:
    raw = load_remediation()
    if isinstance(raw, dict) and "_error" in raw:
        return None
    items = raw.get("items") if isinstance(raw, dict) else None
    if isinstance(items, dict):
        return items.get(check_id)
    if isinstance(items, list):
        for row in items:
            if isinstance(row, dict) and row.get("id") == check_id:
                return row
    return None


def enrich_assessment(assessment: Assessment) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in assessment.findings:
        rem = remediation_for(f.remediation_id or f.check_id)
        out.append({"finding": f.to_dict(), "remediation": rem})
    return out


def markdown_report(assessment: Assessment) -> str:
    mode = (assessment.meta or {}).get("mode") or "auto"
    secured = (assessment.meta or {}).get("secured") or {}
    badge = secured.get("badge") or "In progress"
    lines = [
        "# Security assessment report",
        "",
        f"- **Target:** `{assessment.target_url}`",
        f"- **Assessment ID:** `{assessment.id}`",
        f"- **Maintainer attestation:** {assessment.authorized_by}",
        f"- **Created:** {assessment.created_at}",
        f"- **Mode:** {mode}",
        f"- **Risk score:** {assessment.risk_score}",
        f"- **Badge:** **{badge}**"
        + (
            f" (closed {secured.get('closed')}/{secured.get('total_206')}; "
            f"open {secured.get('open')})"
            if secured
            else ""
        ),
        "",
    ]
    if secured.get("note"):
        lines.extend([f"> {secured['note']}", ""])
    if not secured.get("secured"):
        lines.extend(
            [
                "## Fix first",
                "",
                "Work Fail → Blocked → Manual. Use fix guidance / procedures, apply secure patterns, "
                "then verify or submit Manual results until badge is **Secured**.",
                "",
            ]
        )
    lines.extend(["## Findings", ""])
    for f in assessment.findings:
        rem = remediation_for(f.remediation_id or f.check_id) or {}
        lines.append(f"### {f.check_id} — {f.title}")
        lines.append(f"- **Status:** {f.status.value}")
        lines.append(f"- **Severity:** {f.severity.value}")
        lines.append(f"- **Execution:** {f.execution_mode}")
        lines.append(f"- **Detail:** {f.detail}")
        if f.affected:
            lines.append(f"- **Affected:** {f.affected}")
        if f.checklist_ids:
            lines.append(f"- **Checklist:** {', '.join(str(i) for i in f.checklist_ids)}")
        if f.wstg_ids:
            lines.append(f"- **WSTG:** {', '.join(f.wstg_ids)}")
        rem_text = f.remediation or rem.get("secure_pattern") or rem.get("why") or ""
        if rem_text:
            lines.append(f"- **Remediation:** {rem_text}")
        ver = f.verification or rem.get("verify") or ""
        if ver:
            lines.append(f"- **Verification:** {ver}")
        if f.evidence:
            lines.append(f"- **Evidence keys:** {', '.join(sorted(f.evidence.keys()))}")
        lines.append("")

    cov = (assessment.meta or {}).get("catalog_coverage") or {}
    if cov:
        lines.append("## Catalog coverage (70 + 136)")
        lines.append("")
        lines.append(cov.get("note") or "")
        lines.append("")
        c70 = cov.get("checklist_70") or {}
        w136 = cov.get("wstg_136") or {}
        s70 = c70.get("summary") or {}
        s136 = w136.get("summary") or {}
        lines.append(
            f"- **Checklist-70:** pass={s70.get('pass')} fail={s70.get('fail')} "
            f"na={s70.get('na')} manual={s70.get('manual')} "
            f"automated={s70.get('automated')}/{s70.get('total')}"
        )
        lines.append(
            f"- **WSTG-136:** pass={s136.get('pass')} fail={s136.get('fail')} "
            f"na={s136.get('na')} manual={s136.get('manual')} "
            f"automated={s136.get('automated')}/{s136.get('total')}"
        )
        lines.append("")
        lines.append("### Checklist-70 (non-N/A)")
        for row in c70.get("items") or []:
            if row.get("status") == Status.NA.value:
                continue
            lines.append(
                f"- [{row.get('status')}] #{row.get('id')} {row.get('title')} "
                f"← {', '.join(row.get('from_checks') or [])}"
            )
        lines.append("")
        lines.append("### WSTG-136 (non-N/A)")
        for row in w136.get("items") or []:
            if row.get("status") == Status.NA.value:
                continue
            lines.append(
                f"- [{row.get('status')}] {row.get('id')} {row.get('title')} "
                f"← {', '.join(row.get('from_checks') or [])}"
            )
        lines.append("")

    mx = (assessment.meta or {}).get("coverage_matrix") or {}
    impl = mx.get("implementation_matrix_totals") or {}
    if impl:
        lines.append("## Implementation matrix totals")
        lines.append("")
        lines.append(
            f"- Checklist with automation: {impl.get('checklist_with_automation')} "
            f"(manual-only {impl.get('checklist_manual_only')})"
        )
        lines.append(
            f"- WSTG with automation: {impl.get('wstg_with_automation')} "
            f"(manual-only {impl.get('wstg_manual_only')})"
        )
        lines.append("")
    return "\n".join(lines)
