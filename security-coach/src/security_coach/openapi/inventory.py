"""Normalize OpenAPI paths into an operation inventory."""

from __future__ import annotations

from typing import Any

from .parser import MAX_OPS, OpenAPIParseError, deref

_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _security_schemes(doc: dict[str, Any]) -> dict[str, Any]:
    comps = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    schemes = comps.get("securitySchemes") if isinstance(comps.get("securitySchemes"), dict) else {}
    out = {}
    for name, scheme in schemes.items():
        if not isinstance(scheme, dict):
            continue
        out[str(name)] = {
            "type": scheme.get("type"),
            "scheme": scheme.get("scheme"),
            "in": scheme.get("in"),
            "name": scheme.get("name"),
            "flows": sorted((scheme.get("flows") or {}).keys())
            if isinstance(scheme.get("flows"), dict)
            else [],
        }
    return out


def _op_security(doc: dict[str, Any], op: dict[str, Any]) -> list[Any]:
    if "security" in op:
        return list(op.get("security") or [])
    return list(doc.get("security") or [])


def _params(doc: dict[str, Any], path_item: dict[str, Any], op: dict[str, Any]) -> list[dict[str, Any]]:
    raw = list(path_item.get("parameters") or []) + list(op.get("parameters") or [])
    out = []
    for p in raw:
        p = deref(doc, p)
        if not isinstance(p, dict):
            continue
        out.append(
            {
                "name": p.get("name"),
                "in": p.get("in"),
                "required": bool(p.get("required")),
                "schema_type": ((p.get("schema") or {}) if isinstance(p.get("schema"), dict) else {}).get(
                    "type"
                ),
            }
        )
    return out[:40]


def _body_props(doc: dict[str, Any], op: dict[str, Any]) -> dict[str, Any]:
    body = deref(doc, op.get("requestBody"))
    if not isinstance(body, dict):
        return {"required": False, "properties": [], "content_types": []}
    content = body.get("content") if isinstance(body.get("content"), dict) else {}
    ctypes = list(content.keys())[:10]
    props: list[str] = []
    required: list[str] = []
    for _ct, media in content.items():
        if not isinstance(media, dict):
            continue
        schema = deref(doc, media.get("schema"))
        if not isinstance(schema, dict):
            continue
        if schema.get("type") == "object" or "properties" in schema:
            props.extend(str(k) for k in (schema.get("properties") or {}).keys())
            required.extend(str(k) for k in (schema.get("required") or []) if isinstance(schema.get("required"), list))
        break
    return {
        "required": bool(body.get("required")),
        "properties": sorted(set(props))[:50],
        "required_properties": sorted(set(required))[:50],
        "content_types": ctypes,
    }


def _response_props(doc: dict[str, Any], op: dict[str, Any]) -> dict[str, Any]:
    responses = op.get("responses") if isinstance(op.get("responses"), dict) else {}
    codes = sorted(str(c) for c in responses.keys())[:20]
    props: list[str] = []
    for code in ("200", "201"):
        resp = responses.get(code) or responses.get(int(code) if code.isdigit() else code)
        resp = deref(doc, resp)
        if not isinstance(resp, dict):
            continue
        content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        for media in content.values():
            if not isinstance(media, dict):
                continue
            schema = deref(doc, media.get("schema"))
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                props.extend(str(k) for k in schema["properties"].keys())
            # unwrap common data envelopes
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                data = schema["properties"].get("data")
                data = deref(doc, data)
                if isinstance(data, dict) and isinstance(data.get("properties"), dict):
                    props.extend(str(k) for k in data["properties"].keys())
        break
    return {"status_codes": codes, "properties": sorted(set(props))[:50]}


def _looks_admin(path: str, op: dict[str, Any], tags: list[str]) -> bool:
    blob = " ".join([path] + tags + [str(op.get("operationId") or ""), str(op.get("summary") or "")]).lower()
    return any(t in blob for t in ("admin", "internal", "manage", "superuser", "root"))


def _has_object_id(params: list[dict[str, Any]], path: str) -> bool:
    if "{" in path and "}" in path:
        return True
    return any(
        (p.get("in") == "path")
        and any(k in str(p.get("name") or "").lower() for k in ("id", "uuid", "slug"))
        for p in params
    )


def _has_tenant(params: list[dict[str, Any]], path: str, body_props: list[str]) -> bool:
    names = [str(p.get("name") or "").lower() for p in params] + [p.lower() for p in body_props]
    if "tenant" in path.lower():
        return True
    return any("tenant" in n for n in names)


def build_operation_inventory(doc: dict[str, Any]) -> dict[str, Any]:
    """Return normalized inventory suitable for evidence (no secrets)."""
    if not isinstance(doc, dict):
        raise OpenAPIParseError("document_not_object")
    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    servers = []
    for s in doc.get("servers") or []:
        if isinstance(s, dict) and s.get("url"):
            servers.append({"url": str(s["url"])[:200]})
    schemes = _security_schemes(doc)
    operations: list[dict[str, Any]] = []
    unsupported: list[str] = []
    for path, path_item in paths.items():
        path_item = deref(doc, path_item)
        if not isinstance(path_item, dict):
            unsupported.append(f"path_item_unresolved:{path}")
            continue
        for method in _HTTP_METHODS:
            if method not in path_item:
                continue
            op = deref(doc, path_item[method])
            if not isinstance(op, dict):
                continue
            if len(operations) >= MAX_OPS:
                unsupported.append("operation_cap_reached")
                break
            tags = [str(t) for t in (op.get("tags") or []) if isinstance(t, (str, int))][:10]
            params = _params(doc, path_item, op)
            body = _body_props(doc, op)
            resp = _response_props(doc, op)
            security = _op_security(doc, op)
            requires_auth = bool(security) and security != [{}]
            # Empty security list [] means explicitly optional/public in OAS3
            if "security" in op and op.get("security") == []:
                requires_auth = False
            entry = {
                "method": method.upper(),
                "path": str(path)[:200],
                "operation_id": (str(op.get("operationId"))[:120] if op.get("operationId") else None),
                "tags": tags,
                "summary": (str(op.get("summary"))[:200] if op.get("summary") else None),
                "parameters": params,
                "request_body": body,
                "responses": resp,
                "security": security[:10],
                "requires_auth_declared": requires_auth,
                "is_write": method in ("post", "put", "patch", "delete"),
                "is_delete": method == "delete",
                "looks_admin": _looks_admin(str(path), op, tags),
                "has_object_id": _has_object_id(params, str(path)),
                "has_tenant_param": _has_tenant(params, str(path), body.get("properties") or []),
            }
            operations.append(entry)
        if "operation_cap_reached" in unsupported:
            break

    meta = doc.get("_security_coach_meta") if isinstance(doc.get("_security_coach_meta"), dict) else {}
    return {
        "openapi_version": meta.get("openapi_version") or doc.get("openapi"),
        "title": meta.get("title"),
        "fingerprint": meta.get("fingerprint"),
        "servers": servers[:20],
        "security_schemes": schemes,
        "global_security": list(doc.get("security") or [])[:10],
        "operation_count": len(operations),
        "operations": operations,
        "counts": {
            "auth_declared": sum(1 for o in operations if o["requires_auth_declared"]),
            "public_declared": sum(1 for o in operations if not o["requires_auth_declared"]),
            "write": sum(1 for o in operations if o["is_write"]),
            "delete": sum(1 for o in operations if o["is_delete"]),
            "admin_looking": sum(1 for o in operations if o["looks_admin"]),
            "object_id": sum(1 for o in operations if o["has_object_id"]),
            "tenant": sum(1 for o in operations if o["has_tenant_param"]),
        },
        "unsupported": unsupported[:20],
        "limitation": (
            "Inventory reflects the specification contract only — "
            "not live enforcement. External $ref not followed."
        ),
    }
