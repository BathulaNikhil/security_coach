"""Unified input discovery from OpenAPI inventory and explicit fixtures."""

from __future__ import annotations

from typing import Any


def _input_row(
    *,
    input_id: str,
    operation_id: str | None,
    method: str,
    path: str,
    location: str,
    name: str,
    data_type: str | None = None,
    required: bool = False,
    auth_required: bool = False,
    write_op: bool = False,
    source: str,
    confidence: str = "MEDIUM",
    control_ids: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "input_id": input_id,
        "operation_id": operation_id,
        "method": method.upper(),
        "path": path,
        "location": location,
        "name": name,
        "data_type": data_type,
        "required": required,
        "auth_required": auth_required,
        "write_operation": write_op,
        "source": source,
        "confidence": confidence,
        "applicable_control_ids": list(control_ids or []),
        "scope_status": "requires_assessment_scope",
    }


def discover_inputs_from_inventory(inventory: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Extract parameter / body property inputs from a normalized OpenAPI inventory."""
    if not inventory or inventory.get("error"):
        return []
    out: list[dict[str, Any]] = []
    for op in inventory.get("operations") or []:
        if not isinstance(op, dict):
            continue
        method = str(op.get("method") or "GET")
        path = str(op.get("path") or "")
        oid = op.get("operation_id")
        write_op = bool(op.get("is_write")) or method in {"POST", "PUT", "PATCH", "DELETE"}
        if "requires_auth_declared" in op:
            auth_req = bool(op.get("requires_auth_declared"))
        else:
            auth_req = bool(op.get("security") or op.get("auth_declared") or op.get("requires_auth"))
        for p in op.get("parameters") or []:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            loc = str(p.get("in") or "query")
            name = str(p["name"])
            out.append(
                _input_row(
                    input_id=f"{method}:{path}:{loc}:{name}",
                    operation_id=str(oid) if oid else None,
                    method=method,
                    path=path,
                    location=loc,
                    name=name,
                    data_type=p.get("schema_type"),
                    required=bool(p.get("required")),
                    auth_required=auth_req,
                    write_op=write_op,
                    source="openapi_parameter",
                    control_ids=["checklist.16", "wstg.WSTG-INJT-04"],
                )
            )
        body = op.get("request_body") or op.get("body") or {}
        props = body.get("properties") if isinstance(body, dict) else []
        req_props = set(body.get("required_properties") or []) if isinstance(body, dict) else set()
        for prop in props or []:
            name = str(prop)
            out.append(
                _input_row(
                    input_id=f"{method}:{path}:body:{name}",
                    operation_id=str(oid) if oid else None,
                    method=method,
                    path=path,
                    location="body",
                    name=name,
                    required=name in req_props,
                    auth_required=auth_req,
                    write_op=write_op,
                    source="openapi_body_property",
                    control_ids=["checklist.16", "wstg.WSTG-INJT-04", "wstg.WSTG-INJT-19"],
                )
            )
        if len(out) >= 200:
            break
    return out[:200]


def discover_inputs_from_config(auth_config: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Explicit synthetic inputs from auth_config.injection_inputs (never invented)."""
    cfg = auth_config or {}
    raw = cfg.get("injection_inputs") or []
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for item in raw[:50]:
        if not isinstance(item, dict) or not item.get("name") or not item.get("path"):
            continue
        method = str(item.get("method") or "GET")
        path = str(item["path"])
        loc = str(item.get("location") or "query")
        name = str(item["name"])
        out.append(
            _input_row(
                input_id=str(item.get("input_id") or f"{method}:{path}:{loc}:{name}"),
                operation_id=item.get("operation_id"),
                method=method,
                path=path,
                location=loc,
                name=name,
                data_type=item.get("data_type"),
                required=bool(item.get("required")),
                auth_required=bool(item.get("auth_required")),
                write_op=method in {"POST", "PUT", "PATCH", "DELETE"},
                source="explicit_config",
                confidence="HIGH",
                control_ids=list(item.get("control_ids") or ["checklist.16"]),
            )
        )
    return out


def merge_discovered_inputs(
    inventory: dict[str, Any] | None,
    auth_config: dict[str, Any] | None,
) -> dict[str, Any]:
    rows = discover_inputs_from_config(auth_config) + discover_inputs_from_inventory(inventory)
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for r in rows:
        iid = r["input_id"]
        if iid in seen:
            continue
        seen.add(iid)
        deduped.append(r)
    return {
        "input_count": len(deduped),
        "inputs": deduped,
        "sources": sorted({r["source"] for r in deduped}),
        "limitation": "Discovery lists candidate inputs; injectability is not inferred from presence alone.",
    }
