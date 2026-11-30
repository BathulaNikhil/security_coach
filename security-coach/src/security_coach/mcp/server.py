"""FastMCP server — CLI twin: full 206 catalog workflow via shared engine."""

from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..allowlist_runtime import authorize_host, list_runtime_entries
from ..catalog import (
    checklist_items,
    load_adapters,
    load_checklist,
    load_wstg,
    wstg_cases,
)
from ..catalog_matrix import build_implementation_matrix
from ..manual_submit import compare_assessments, list_pending_manual, submit_manual_result
from ..probes.http import probe_url, score_http_basics
from ..remediate import markdown_report
from ..runner import run_assessment_safe
from ..scope import ScopeError, list_effective_allowlist
from ..stack import detect_stack
from ..store import assessment_from_dict, get_assessment, list_assessments, save_assessment
from ..verify import verify_assessment
from .. import prompts as prompt_templates
from ..tools_map import map_checklist_to_wstg, next_practice_item

mcp = FastMCP(
    "security-coach",
    instructions=(
        "Security Coach — 206-point assessment (70 checklist + 136 WSTG) via MCP. "
        "Workflow: authorize_target → assess_url(mode='full') → list_pending_manual_tool → "
        "get_procedure_tool → submit_manual_result_tool → assessment_coverage_tool. "
        "mode=full attaches guided Manual findings for every uncovered catalog entry. "
        "Never produce exploit payloads. Never mark Pass without evidence or a manual submit."
    ),
)


def _lookup_procedure(catalog_ref: str) -> dict[str, Any] | None:
    ref = (catalog_ref or "").strip()
    matrix = build_implementation_matrix()
    if ref.lower().startswith("checklist."):
        cid = int(ref.split(".", 1)[1])
        for row in matrix["checklist_70"]["items"]:
            if int(row["catalog_id"]) == cid:
                return {
                    "ok": True,
                    "catalog_ref": f"checklist.{cid}",
                    "workflow": row["workflow"],
                    "automated_checks": row["automated_checks"],
                    "has_automation": row["has_automation"],
                    "procedure": row["procedure"],
                    "manual_check_id": f"manual.checklist.{cid}",
                }
        return None
    if ref.lower().startswith("wstg."):
        wid = ref.split(".", 1)[1].upper()
        for row in matrix["wstg_136"]["items"]:
            if str(row["catalog_id"]).upper() == wid:
                return {
                    "ok": True,
                    "catalog_ref": f"wstg.{row['catalog_id']}",
                    "workflow": row["workflow"],
                    "automated_checks": row["automated_checks"],
                    "has_automation": row["has_automation"],
                    "procedure": row["procedure"],
                    "manual_check_id": f"manual.wstg.{row['catalog_id']}",
                }
        return None
    # Bare checklist id or WSTG id
    if ref.isdigit():
        return _lookup_procedure(f"checklist.{ref}")
    if ref.upper().startswith("WSTG-"):
        return _lookup_procedure(f"wstg.{ref}")
    return None


def _compact_assessment(data: dict[str, Any]) -> dict[str, Any]:
    """MCP-friendly summary — full 206 lives in coverage_matrix, not giant finding dumps."""
    meta = data.get("meta") or {}
    cov = meta.get("catalog_coverage") or {}
    cm = meta.get("coverage_matrix") or {}
    summary = data.get("summary") or {}
    return {
        "id": data.get("id"),
        "target_url": data.get("target_url"),
        "authorized_by": data.get("authorized_by"),
        "created_at": data.get("created_at"),
        "risk_score": data.get("risk_score"),
        "mode": meta.get("mode"),
        "findings_summary": summary,
        "layers": meta.get("layers"),
        "checklist_70_summary": (cov.get("checklist_70") or {}).get("summary")
        or (cm.get("checklist_70") or {}).get("summary"),
        "wstg_136_summary": (cov.get("wstg_136") or {}).get("summary")
        or (cm.get("wstg_136") or {}).get("summary"),
        "implementation_matrix_totals": cm.get("implementation_matrix_totals"),
        "auth_tests_enabled": meta.get("auth_tests_enabled"),
        "note": (
            "Use get_assessment_tool(compact=false) for raw findings; "
            "assessment_coverage_tool for all 206 row statuses; "
            "list_pending_manual_tool + get_procedure_tool + submit_manual_result_tool for Manual rows."
        ),
    }


@mcp.tool()
def catalog_stats_tool() -> dict[str, Any]:
    """Confirm both catalogs are loaded: 70 + 136 = 206."""
    c70 = checklist_items()
    w136 = wstg_cases()
    matrix = build_implementation_matrix()
    return {
        "ok": True,
        "checklist_70": len(c70),
        "wstg_136": len(w136),
        "total_206": len(c70) + len(w136),
        "with_automation": {
            "checklist": matrix["checklist_70"]["with_automation"],
            "wstg": matrix["wstg_136"]["with_automation"],
        },
        "manual_only": {
            "checklist": matrix["checklist_70"]["manual_only"],
            "wstg": matrix["wstg_136"]["manual_only"],
        },
        "note": "Every entry has automation and/or a guided manual procedure.",
    }


@mcp.tool()
def list_checklist(week: int | None = None) -> dict[str, Any]:
    items = checklist_items()
    if week is not None:
        items = [i for i in items if i.get("week") == week]
    return {"ok": True, "count": len(items), "week": week, "items": items}


@mcp.tool()
def list_wstg(category: str | None = None) -> dict[str, Any]:
    cases = wstg_cases()
    if category:
        cat = category.strip().upper()
        cases = [
            c
            for c in cases
            if str(c.get("category", "")).upper() == cat
            or str(c.get("id", "")).upper().startswith(f"WSTG-{cat}")
        ]
    return {"ok": True, "count": len(cases), "category": category, "cases": cases}


@mcp.tool()
def get_procedure_tool(catalog_ref: str) -> dict[str, Any]:
    """
    Guided procedure for any of the 206 entries.
    catalog_ref: checklist.12 | 12 | wstg.WSTG-ATHN-01 | WSTG-ATHN-01
    """
    try:
        found = _lookup_procedure(catalog_ref)
    except (TypeError, ValueError) as exc:
        return {"ok": False, "error": "invalid_ref", "detail": str(exc)}
    if not found:
        return {"ok": False, "error": "not_found", "detail": catalog_ref}
    return found


@mcp.tool()
def coverage_matrix_tool(
    include_procedures: bool = False,
    catalog: str = "all",
    offset: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """
    Implementation matrix for catalog entries (paginated).
    catalog: all | checklist | wstg
    """
    matrix = build_implementation_matrix()
    cat = (catalog or "all").strip().lower()
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), 206))

    def _slice(rows: list[dict[str, Any]]) -> dict[str, Any]:
        slim = []
        for r in rows[offset : offset + limit]:
            if include_procedures:
                slim.append(r)
            else:
                slim.append({k: r[k] for k in r if k != "procedure"})
        return {
            "offset": offset,
            "limit": limit,
            "returned": len(slim),
            "total": len(rows),
            "items": slim,
        }

    out: dict[str, Any] = {"ok": True, "note": matrix["note"]}
    if cat in ("all", "checklist"):
        out["checklist_70"] = {
            "total": matrix["checklist_70"]["total"],
            "with_automation": matrix["checklist_70"]["with_automation"],
            "manual_only": matrix["checklist_70"]["manual_only"],
            **_slice(matrix["checklist_70"]["items"]),
        }
    if cat in ("all", "wstg"):
        out["wstg_136"] = {
            "total": matrix["wstg_136"]["total"],
            "with_automation": matrix["wstg_136"]["with_automation"],
            "manual_only": matrix["wstg_136"]["manual_only"],
            **_slice(matrix["wstg_136"]["items"]),
        }
    return out


@mcp.tool()
def assessment_coverage_tool(
    assessment_id: str,
    catalog: str = "all",
    status: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """
    Per-assessment status for all 206 catalog rows (from coverage_matrix / catalog_coverage).
    status filter: Pass|Fail|N/A|Manual|Blocked|Error (optional).
    """
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found"}
    meta = a.meta or {}
    cm = meta.get("coverage_matrix") or {}
    cov = meta.get("catalog_coverage") or {}
    cat = (catalog or "all").strip().lower()
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), 206))
    status_f = status.strip() if status else None

    def _rows(key: str, source: dict[str, Any]) -> list[dict[str, Any]]:
        block = source.get(key) or {}
        items = list(block.get("items") or [])
        if status_f:
            items = [r for r in items if str(r.get("status")) == status_f]
        return items

    # Prefer coverage_matrix (has Manual rollup); fall back to catalog_coverage
    prefer = cm if cm.get("checklist_70") else cov
    out: dict[str, Any] = {
        "ok": True,
        "assessment_id": a.id,
        "mode": meta.get("mode"),
    }
    if cat in ("all", "checklist"):
        rows = _rows("checklist_70", prefer)
        # Normalize id field
        norm = []
        for r in rows:
            norm.append(
                {
                    "catalog_id": r.get("catalog_id", r.get("id")),
                    "title": r.get("title"),
                    "status": r.get("status"),
                    "workflow": r.get("workflow"),
                    "source": r.get("source"),
                    "automated_checks": r.get("automated_checks") or r.get("from_checks") or [],
                }
            )
        out["checklist_70"] = {
            "summary": (prefer.get("checklist_70") or {}).get("summary"),
            "offset": offset,
            "returned": len(norm[offset : offset + limit]),
            "filtered_total": len(norm),
            "items": norm[offset : offset + limit],
        }
    if cat in ("all", "wstg"):
        rows = _rows("wstg_136", prefer)
        norm = []
        for r in rows:
            norm.append(
                {
                    "catalog_id": r.get("catalog_id", r.get("id")),
                    "title": r.get("title"),
                    "category": r.get("category"),
                    "status": r.get("status"),
                    "workflow": r.get("workflow"),
                    "source": r.get("source"),
                    "automated_checks": r.get("automated_checks") or r.get("from_checks") or [],
                }
            )
        out["wstg_136"] = {
            "summary": (prefer.get("wstg_136") or {}).get("summary"),
            "offset": offset,
            "returned": len(norm[offset : offset + limit]),
            "filtered_total": len(norm),
            "items": norm[offset : offset + limit],
        }
    return out


@mcp.tool()
def detect_stack_tool(repo_path: str) -> dict[str, Any]:
    path = (repo_path or "").strip()
    if not path:
        return {"ok": False, "error": "repo_path_required"}
    return detect_stack(path)


@mcp.tool()
def probe_url_tool(base_url: str, path: str = "/", allow_private: bool = False) -> dict[str, Any]:
    from ..scope import private_targets_allowed

    url = (base_url or "").strip()
    if not url:
        return {"ok": False, "error": "base_url_required"}
    with private_targets_allowed(allow_private):
        return probe_url(url, path=path)


@mcp.tool()
def score_http_basics_tool(base_url: str, allow_private: bool = False) -> dict[str, Any]:
    from ..scope import private_targets_allowed

    url = (base_url or "").strip()
    if not url:
        return {"ok": False, "error": "base_url_required"}
    with private_targets_allowed(allow_private):
        return score_http_basics(url)


@mcp.tool()
def next_practice_item_tool(completed_ids: list[int] | None = None) -> dict[str, Any]:
    return next_practice_item(completed_ids)


@mcp.tool()
def map_checklist_to_wstg_tool(checklist_id: int) -> dict[str, Any]:
    return map_checklist_to_wstg(checklist_id)


@mcp.tool()
def authorize_target(host_or_url: str, authorized_by: str = "mcp") -> dict[str, Any]:
    """Add a host to the runtime allowlist (dynamic URLs)."""
    try:
        return authorize_host(host_or_url, authorized_by=authorized_by)
    except ScopeError as exc:
        return {"ok": False, "error": "scope_denied", "detail": str(exc)}


@mcp.tool()
def list_allowlist_tool() -> dict[str, Any]:
    return {
        "ok": True,
        "hosts": list_effective_allowlist(),
        "runtime_entries": list_runtime_entries(),
    }


@mcp.tool()
def assess_url(
    target_url: str,
    authorized_by: str = "mcp",
    repo_path: str | None = None,
    authorize: bool = True,
    allow_private: bool = False,
    mode: str = "full",
    allow_authenticated: bool = False,
    allow_lockout_probe: bool = False,
    credentials: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
    api_base: str | None = None,
    compact: bool = True,
) -> dict[str, Any]:
    """
    Assess a site. Default mode='full' covers all 206 via probes + Manual guides.
    compact=true (default) returns summaries + assessment_id (use other tools for detail).
    """
    if mode not in ("auto", "full"):
        return {"ok": False, "error": "invalid_mode", "detail": "use auto or full"}
    result = run_assessment_safe(
        target_url,
        authorized_by=authorized_by,
        repo_path=repo_path,
        authorize=authorize,
        allow_private=allow_private,
        mode=mode,  # type: ignore[arg-type]
        allow_authenticated=allow_authenticated,
        credentials=credentials,
        auth_config=auth_config,
        roles=roles,
        api_base=api_base,
        allow_lockout_probe=allow_lockout_probe,
    )
    if result.get("ok") and result.get("assessment"):
        a = assessment_from_dict(result["assessment"])
        save_assessment(a)
        result["assessment_id"] = a.id
        # Validate 206 coverage rows exist
        cm = (a.meta or {}).get("coverage_matrix") or {}
        c_total = ((cm.get("checklist_70") or {}).get("summary") or {}).get("total")
        w_total = ((cm.get("wstg_136") or {}).get("summary") or {}).get("total")
        result["catalog_totals"] = {
            "checklist_70": c_total,
            "wstg_136": w_total,
            "total_206": (c_total or 0) + (w_total or 0),
        }
        if compact:
            result["assessment"] = _compact_assessment(a.to_dict())
    return result


@mcp.tool()
def list_pending_manual_tool(
    assessment_id: str,
    offset: int = 0,
    limit: int = 40,
) -> dict[str, Any]:
    try:
        result = list_pending_manual(assessment_id)
    except KeyError as exc:
        return {"ok": False, "error": "not_found", "detail": str(exc)}
    pending = result.get("pending") or []
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), 200))
    slice_ = pending[offset : offset + limit]
    return {
        "ok": True,
        "assessment_id": result["assessment_id"],
        "pending_count": result["pending_count"],
        "offset": offset,
        "returned": len(slice_),
        "pending": slice_,
        "hint": "get_procedure_tool('checklist.N') or get_procedure_tool('wstg.WSTG-…') then submit_manual_result_tool",
    }


@mcp.tool()
def submit_manual_result_tool(
    assessment_id: str,
    check_id: str,
    status: str,
    evidence: str = "",
    notes: str = "",
    submitted_by: str = "mcp",
    compact: bool = True,
) -> dict[str, Any]:
    try:
        a = submit_manual_result(
            assessment_id,
            check_id,
            status,
            evidence=evidence,
            notes=notes,
            submitted_by=submitted_by,
        )
        payload = _compact_assessment(a.to_dict()) if compact else a.to_dict()
        return {"ok": True, "assessment_id": a.id, "updated_check_id": check_id, "assessment": payload}
    except KeyError as exc:
        return {"ok": False, "error": "not_found", "detail": str(exc)}
    except ValueError as exc:
        return {"ok": False, "error": "invalid_status", "detail": str(exc)}


@mcp.tool()
def compare_assessments_tool(assessment_a: str, assessment_b: str) -> dict[str, Any]:
    try:
        return compare_assessments(assessment_a, assessment_b)
    except KeyError as exc:
        return {"ok": False, "error": "not_found", "detail": str(exc)}


@mcp.tool()
def get_assessment_tool(assessment_id: str, compact: bool = True) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found"}
    data = a.to_dict()
    if compact:
        return {"ok": True, "assessment": _compact_assessment(data)}
    return {"ok": True, "assessment": data}


@mcp.tool()
def report_markdown_tool(assessment_id: str) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "error": "not_found"}
    return {"ok": True, "assessment_id": a.id, "markdown": markdown_report(a)}


@mcp.tool()
def verify_assessment_tool(
    assessment_id: str,
    authorized_by: str = "mcp",
    allow_private: bool = False,
    compact: bool = True,
) -> dict[str, Any]:
    from ..scope import private_targets_allowed

    try:
        with private_targets_allowed(allow_private):
            a = verify_assessment(assessment_id, authorized_by=authorized_by)
        save_assessment(a)
        data = a.to_dict()
        return {
            "ok": True,
            "assessment_id": a.id,
            "assessment": _compact_assessment(data) if compact else data,
        }
    except KeyError:
        return {"ok": False, "error": "not_found"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "verify_failed", "detail": str(exc)}


@mcp.tool()
def list_assessments_tool(limit: int = 50) -> dict[str, Any]:
    return {"ok": True, "items": list_assessments(limit=limit)}


@mcp.resource("coach://checklist/70")
def resource_checklist() -> str:
    return json.dumps(load_checklist(), indent=2)


@mcp.resource("coach://wstg/136")
def resource_wstg() -> str:
    return json.dumps(load_wstg(), indent=2)


@mcp.resource("coach://adapters/stacks")
def resource_adapters() -> str:
    return json.dumps(load_adapters(), indent=2)


@mcp.resource("coach://coverage/matrix")
def resource_coverage_matrix() -> str:
    return json.dumps(build_implementation_matrix(), indent=2)


@mcp.resource("coach://catalog/stats")
def resource_catalog_stats() -> str:
    c70 = checklist_items()
    w136 = wstg_cases()
    return json.dumps(
        {
            "checklist_70": len(c70),
            "wstg_136": len(w136),
            "total_206": len(c70) + len(w136),
        },
        indent=2,
    )


@mcp.prompt()
def harden_finding(finding_id: str, stack: str) -> str:
    return prompt_templates.harden_finding(finding_id, stack)


@mcp.prompt()
def next_gap(target_url: str, stack: str) -> str:
    return prompt_templates.next_gap(target_url, stack)


@mcp.prompt()
def run_206_assessment(target_url: str) -> str:
    return (
        f"Run a full 206-point assessment of {target_url} using Security Coach MCP:\n"
        "1) authorize_target\n"
        "2) assess_url(mode='full', allow_private if localhost, compact=true)\n"
        "3) catalog_stats_tool to confirm 70+136\n"
        "4) assessment_coverage_tool for Pass/Fail/Manual/N/A rows\n"
        "5) list_pending_manual_tool → get_procedure_tool → submit_manual_result_tool with evidence\n"
        "Never invent Pass. Never produce exploit payloads."
    )


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
