"""Phase 15 — schema-driven authenticated API security checks."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin

from ..auth_identities import ownership_evidence, sanitize_identity, test_accounts_confirmed
from ..models import ExecutionMode, Finding, Severity, Status
from ..openapi.runtime import fill_path_template, load_inventory_for_ctx, pick_ops
from ..probes.http import scoped_request
from ..scope import ScopeError, assert_in_scope
from ._meta import map_for
from .base import CheckContext, CheckSpec, register
from .eval_policy import classify_access_response, redact_body_markers, _body_fp


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    finding.execution_mode = ExecutionMode.AUTOMATED.value
    return finding


def _api_root(ctx: CheckContext) -> str:
    return str(ctx.api_base or ctx.auth_config.get("api_base") or ctx.target_url).rstrip("/")


def _join(base: str, path: str) -> str:
    if path.startswith("http"):
        return path
    return urljoin(base + "/", path.lstrip("/"))


def _role_headers(role: dict) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    if role.get("token"):
        hdrs["Authorization"] = f"Bearer {role['token']}"
    if role.get("api_key"):
        hdrs["X-API-Key"] = str(role["api_key"])
    if role.get("cookie"):
        hdrs["Cookie"] = str(role["cookie"]).split(";", 1)[0]
    return hdrs


def _spa_baseline(ctx: CheckContext) -> set[str]:
    from ..probes.http import probe_url

    fps: set[str] = set()
    for path in ("/", "/__security_coach_spa_canary__"):
        probe = probe_url(ctx.target_url, path, max_body_bytes=512)
        markers = redact_body_markers(probe.get("body_snip") or "")
        fp = _body_fp(probe.get("body_snip"))
        if probe.get("ok") and probe.get("status") == 200 and markers.get("looks_html") and fp:
            fps.add(fp)
    return fps


def _openapi_gate(ctx: CheckContext, check_id: str, title: str) -> Finding | None:
    blocked = ctx.api_gate_blocked(check_id, title)
    if blocked:
        return _enrich(blocked)
    return None


def _auth_gate(ctx: CheckContext, check_id: str, title: str) -> Finding | None:
    blocked = ctx.auth_gate_blocked(check_id, title)
    return _enrich(blocked) if blocked else None


@register
class ApiOpenapiInventoryCheck:
    check_id = "api.openapi_inventory"
    title = "OpenAPI operation inventory"
    spec = CheckSpec(
        check_id="api.openapi_inventory",
        title="OpenAPI operation inventory",
        category="APIT",
        permissions=["allow_api_probes"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _openapi_gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        inv = load_inventory_for_ctx(ctx)
        if not inv.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED if inv.get("error") == "missing_openapi" else Status.ERROR,
                    severity=Severity.INFO,
                    detail=str(inv.get("detail") or inv.get("error")),
                    evidence={"error": inv.get("error")},
                    affected=ctx.target_url,
                )
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=Status.PASS,
                severity=Severity.INFO,
                detail=(
                    f"Parsed OpenAPI {inv.get('openapi_version')} with "
                    f"{inv.get('operation_count')} operations "
                    f"(spec observation — not live security proof)"
                ),
                evidence={
                    "scenario_id": "api.openapi_inventory",
                    "fingerprint": inv.get("fingerprint"),
                    "openapi_version": inv.get("openapi_version"),
                    "title": inv.get("title"),
                    "counts": inv.get("counts"),
                    "servers": inv.get("servers"),
                    "security_schemes": inv.get("security_schemes"),
                    "unsupported": inv.get("unsupported"),
                    "sample_operations": [
                        {
                            "method": o.get("method"),
                            "path": o.get("path"),
                            "operation_id": o.get("operation_id"),
                            "requires_auth_declared": o.get("requires_auth_declared"),
                        }
                        for o in (inv.get("operations") or [])[:15]
                    ],
                    "limitation": inv.get("limitation"),
                    "evidence_strength": "specification_only",
                },
                affected=ctx.target_url,
                remediation="Keep OpenAPI accurate; enforce auth in the application, not only in the spec.",
                verification="Inventory counts should match intended API surface.",
            )
        )


@register
class ApiOpenapiAuthEnforcementCheck:
    check_id = "api.openapi_auth_enforcement"
    title = "OpenAPI-declared auth enforced live"
    spec = CheckSpec(
        check_id="api.openapi_auth_enforcement",
        title="OpenAPI-declared auth enforced live",
        category="APIT",
        permissions=["allow_api_probes"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _openapi_gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        inv = load_inventory_for_ctx(ctx)
        if not inv.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=str(inv.get("detail") or "OpenAPI required"),
                    evidence={"error": inv.get("error")},
                    affected=ctx.target_url,
                )
            )
        # Prefer configured path; else first GET with declared auth
        configured = ctx.auth_config.get("api_protected_path") or ctx.auth_config.get("protected_url")
        candidates = pick_ops(
            inv,
            predicate=lambda o: o.get("method") == "GET" and o.get("requires_auth_declared") and not o.get("has_object_id"),
        )
        if configured:
            path = str(configured)
            method = "GET"
            op_id = None
        elif candidates:
            path = str(candidates[0]["path"])
            method = "GET"
            op_id = candidates[0].get("operation_id")
        else:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="No GET operation with declared security (and no api_protected_path)",
                    evidence={"fingerprint": inv.get("fingerprint")},
                    affected=ctx.target_url,
                )
            )
        url = _join(_api_root(ctx), path)
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=str(exc),
                    affected=url,
                )
            )
        resp = scoped_request(url, method=method, max_body_bytes=512, allow_methods=("GET",))
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        baseline = _spa_baseline(ctx)
        classified = classify_access_response(
            code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=baseline,
        )
        cls = classified["class"]
        if cls == "denied":
            st, detail, sev = Status.PASS, f"Anonymous call denied ({code})", Severity.INFO
        elif cls == "granted":
            st, detail, sev = (
                Status.FAIL,
                "Spec declares auth but anonymous access returned granted content",
                Severity.HIGH,
            )
        elif cls in ("spa_soft_404", "html_unconfirmed"):
            st, detail, sev = Status.MANUAL, f"HTML response classified {cls}", Severity.MEDIUM
        else:
            st, detail, sev = Status.MANUAL, f"Inconclusive status {code}", Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "api.openapi_auth_enforcement",
                    "spec_fingerprint": inv.get("fingerprint"),
                    "operation_id": op_id,
                    "method": method,
                    "path": path,
                    "status": code,
                    "access_class": cls,
                    "spec_requires_auth_declared": True,
                    "limitation": "Single sample operation — not all secured endpoints",
                },
                affected=url,
                remediation="Enforce authentication server-side for operations marked secure in OpenAPI.",
                verification="Anonymous GET to protected operation must yield 401/403 (not granted JSON).",
            )
        )


@register
class ApiOpenapiBolaCheck:
    check_id = "api.openapi_bola"
    title = "OpenAPI-informed object-level authorization"
    spec = CheckSpec(
        check_id="api.openapi_bola",
        title="OpenAPI-informed BOLA/IDOR",
        category="APIT",
        permissions=["allow_api_probes", "allow_authenticated"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _openapi_gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        auth_blocked = _auth_gate(ctx, self.check_id, self.title)
        if auth_blocked:
            return auth_blocked
        inv = load_inventory_for_ctx(ctx)
        role_a = ctx.roles.get("a") or {}
        role_b = ctx.roles.get("b") or {}
        template = ctx.auth_config.get("object_url_template") or ctx.roles.get("object_url_template")
        id_b = ctx.auth_config.get("object_id_b") or role_b.get("object_id")
        # Prefer explicit template; else inventory path with {id}-like param
        if not template and inv.get("ok"):
            for op in pick_ops(
                inv,
                predicate=lambda o: o.get("method") == "GET" and o.get("has_object_id"),
            ):
                template = op.get("path")
                break
        if not (role_a and template and id_b):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Need role A, object template/path, and object_id_b for BOLA scenario",
                    evidence={"spec_fingerprint": inv.get("fingerprint") if inv.get("ok") else None},
                    affected=ctx.target_url,
                )
            )
        # Fill common placeholders
        path = fill_path_template(
            str(template),
            {
                "id": str(id_b),
                "orderId": str(id_b),
                "userId": str(id_b),
                "invoiceId": str(id_b),
                "projectId": str(id_b),
                "objectId": str(id_b),
            },
        )
        url = _join(_api_root(ctx), path)
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=str(exc),
                    affected=url,
                )
            )
        resp = scoped_request(
            url, method="GET", headers=_role_headers(role_a), max_body_bytes=512, allow_methods=("GET",)
        )
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        baseline = _spa_baseline(ctx)
        classified = classify_access_response(
            code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=baseline,
        )
        markers = [m for m in (role_b.get("identity_id"), role_b.get("object_id"), id_b) if m]
        own = ownership_evidence(resp.get("body_snip"), expected_markers=[str(m) for m in markers])
        cls = classified["class"]
        if cls == "denied":
            st, detail, sev = Status.PASS, f"Role A denied Role B object ({code})", Severity.INFO
        elif cls == "granted":
            st, detail, sev = Status.FAIL, "Role A granted access to Role B object URL", Severity.CRITICAL
            if own.get("confirmed_foreign_resource"):
                detail = "BOLA: foreign ownership markers present in response"
        elif cls in ("spa_soft_404", "html_unconfirmed"):
            st, detail, sev = Status.MANUAL, f"HTML {cls} — inconclusive for BOLA", Severity.MEDIUM
        else:
            st, detail, sev = Status.MANUAL, f"Inconclusive status {code}", Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "api.openapi_bola",
                    "spec_fingerprint": inv.get("fingerprint") if inv.get("ok") else None,
                    "path": path,
                    "status": code,
                    "access_class": cls,
                    "identity_a": sanitize_identity(role_a, default_id="a"),
                    "identity_b": sanitize_identity(role_b, default_id="b"),
                    "ownership": own,
                    "expected_decision": "deny",
                    "actual_decision": cls,
                    "limitation": "Synthetic object only — not full BOLA enumeration",
                },
                affected=url,
                remediation="Enforce object-level authorization using caller identity, not client-supplied IDs alone.",
                verification="Role A must not retrieve Role B synthetic object content.",
            )
        )


@register
class ApiOpenapiBflaCheck:
    check_id = "api.openapi_bfla"
    title = "OpenAPI-informed function-level authorization"
    spec = CheckSpec(
        check_id="api.openapi_bfla",
        title="OpenAPI-informed BFLA",
        category="APIT",
        permissions=["allow_api_probes", "allow_authenticated"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _openapi_gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        auth_blocked = _auth_gate(ctx, self.check_id, self.title)
        if auth_blocked:
            return auth_blocked
        inv = load_inventory_for_ctx(ctx)
        role_a = ctx.roles.get("a") or ctx.roles.get("low") or {}
        admin_url = ctx.auth_config.get("admin_url") or ctx.roles.get("admin_url")
        op_id = None
        if not admin_url and inv.get("ok"):
            for op in pick_ops(inv, predicate=lambda o: o.get("looks_admin") and o.get("method") == "GET"):
                admin_url = op.get("path")
                op_id = op.get("operation_id")
                break
        if not (role_a and admin_url):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Need low-priv role and admin_url or admin-looking GET in OpenAPI",
                    evidence={"spec_fingerprint": inv.get("fingerprint") if inv.get("ok") else None},
                    affected=ctx.target_url,
                )
            )
        url = _join(_api_root(ctx), str(admin_url))
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=str(exc),
                    affected=url,
                )
            )
        resp = scoped_request(
            url, method="GET", headers=_role_headers(role_a), max_body_bytes=512, allow_methods=("GET",)
        )
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        classified = classify_access_response(
            code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=_spa_baseline(ctx),
        )
        cls = classified["class"]
        if cls == "denied":
            st, detail, sev = Status.PASS, f"Low role denied admin operation ({code})", Severity.INFO
        elif cls == "granted":
            st, detail, sev = Status.FAIL, "Low role accessed admin-looking operation", Severity.CRITICAL
        elif cls in ("spa_soft_404", "html_unconfirmed"):
            st, detail, sev = Status.MANUAL, f"HTML {cls}", Severity.MEDIUM
        else:
            st, detail, sev = Status.MANUAL, f"Inconclusive {code}", Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "api.openapi_bfla",
                    "spec_fingerprint": inv.get("fingerprint") if inv.get("ok") else None,
                    "operation_id": op_id,
                    "path": admin_url,
                    "status": code,
                    "access_class": cls,
                    "identity": sanitize_identity(role_a, default_id="low"),
                    "expected_decision": "deny",
                    "actual_decision": cls,
                    "limitation": "Admin path inferred from tags/names unless admin_url configured",
                },
                affected=url,
                remediation="Enforce role checks on privileged operations server-side.",
                verification="Low-priv identity must receive 401/403 on admin operations.",
            )
        )


@register
class ApiOpenapiExcessExposureCheck:
    check_id = "api.openapi_excess_exposure"
    title = "OpenAPI response excess / sensitive field exposure"
    spec = CheckSpec(
        check_id="api.openapi_excess_exposure",
        title="Excessive data exposure hint",
        category="APIT",
        permissions=["allow_api_probes", "allow_authenticated"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _openapi_gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        if not test_accounts_confirmed(ctx.auth_config, ctx.roles):
            # Allow inventory-only MANUAL without auth when path configured anonymously
            pass
        inv = load_inventory_for_ctx(ctx)
        if not inv.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="OpenAPI required for documented response comparison",
                    evidence={"error": inv.get("error")},
                    affected=ctx.target_url,
                )
            )
        path = ctx.auth_config.get("api_protected_path") or ctx.auth_config.get("protected_url")
        documented: set[str] = set()
        for op in pick_ops(inv, predicate=lambda o: o.get("method") == "GET"):
            documented.update(op.get("responses", {}).get("properties") or [])
            if path and op.get("path") == path:
                documented = set(op.get("responses", {}).get("properties") or [])
                break
        if not path:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Configure api_protected_path for authenticated response sampling",
                    affected=ctx.target_url,
                )
            )
        auth_blocked = _auth_gate(ctx, self.check_id, self.title)
        if auth_blocked:
            return auth_blocked
        # Prefer primary credentials / owner identity for an authorized sample response
        headers: dict[str, str] = {}
        if ctx.credentials.get("token"):
            headers = {"Authorization": f"Bearer {ctx.credentials['token']}"}
        else:
            role = ctx.roles.get("owner") or ctx.roles.get("a") or {}
            headers = _role_headers(role)
        if not headers:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Authenticated sample requires token or role material",
                    affected=ctx.target_url,
                )
            )
        url = _join(_api_root(ctx), str(path))
        resp = scoped_request(url, method="GET", headers=headers, max_body_bytes=1024, allow_methods=("GET",))
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        body = resp.get("body_snip") or ""
        try:
            data = json.loads(body) if body.strip().startswith("{") else None
        except json.JSONDecodeError:
            data = None
        if not isinstance(data, dict):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.NA,
                    severity=Severity.INFO,
                    detail="Response is not a JSON object — cannot compare fields",
                    evidence={"status": resp.get("status")},
                    affected=url,
                )
            )
        keys = sorted(str(k) for k in data.keys())
        undocumented = [k for k in keys if documented and k not in documented]
        sensitive_names = [
            k
            for k in keys
            if any(
                s in k.lower()
                for s in ("password", "secret", "ssn", "token", "refresh", "private_key", "credit")
            )
        ]
        # Never store values — names only
        if sensitive_names:
            st, detail, sev = (
                Status.FAIL,
                f"Sensitive-looking field names present: {', '.join(sensitive_names[:8])}",
                Severity.HIGH,
            )
        elif undocumented:
            st, detail, sev = (
                Status.MANUAL,
                f"{len(undocumented)} undocumented field name(s) vs OpenAPI response schema",
                Severity.LOW,
            )
        else:
            st, detail, sev = Status.PASS, "No sensitive-named or undocumented fields detected on sample", Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "api.openapi_excess_exposure",
                    "spec_fingerprint": inv.get("fingerprint"),
                    "field_names": keys[:40],
                    "documented_names": sorted(documented)[:40],
                    "undocumented_names": undocumented[:20],
                    "sensitive_named_fields": sensitive_names[:20],
                    "limitation": "Field-name heuristics only — values never stored; not full PII classification",
                },
                affected=url,
                remediation="Return only authorized fields; strip secrets and internal metadata.",
                verification="Authenticated sample responses must not include secret-named fields.",
            )
        )


@register
class ApiOpenapiSchemaInputCheck:
    check_id = "api.openapi_schema_input"
    title = "OpenAPI required-field rejection"
    spec = CheckSpec(
        check_id="api.openapi_schema_input",
        title="OpenAPI required-field rejection",
        category="APIT",
        permissions=["allow_api_probes"],
        safe_policy="Single POST missing one required field to synthetic/echo path",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _openapi_gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        inv = load_inventory_for_ctx(ctx)
        path = ctx.auth_config.get("api_post_path") or "/api/echo"
        required: list[str] = []
        if inv.get("ok"):
            for op in pick_ops(inv, predicate=lambda o: o.get("method") == "POST" and o.get("path") == path):
                required = list(op.get("request_body", {}).get("required_properties") or [])
                break
            if not required:
                for op in pick_ops(
                    inv,
                    predicate=lambda o: o.get("method") == "POST"
                    and (o.get("request_body", {}) or {}).get("required_properties"),
                ):
                    path = op.get("path") or path
                    required = list(op.get("request_body", {}).get("required_properties") or [])
                    break
        url = _join(_api_root(ctx), str(path))
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=str(exc),
                    affected=url,
                )
            )
        # Omit first required property when known; else send empty object
        payload: dict[str, Any] = {"security_coach_probe": True}
        omitted = None
        if required:
            omitted = required[0]
            for name in required[1:]:
                payload[name] = "x"
        resp = scoped_request(
            url,
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps(payload).encode("utf-8"),
            max_body_bytes=512,
            allow_methods=("POST",),
        )
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.LOW,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        if code == 404:
            st, detail = Status.NA, "POST path not found — configure api_post_path / OpenAPI POST"
        elif code in (400, 422):
            st, detail = Status.PASS, f"Missing/invalid body rejected ({code})"
        elif code in (200, 201) and omitted:
            st, detail = Status.FAIL, f"Accepted POST despite omitting required property '{omitted}'"
        elif code in (200, 201):
            st, detail = Status.MANUAL, "POST accepted empty/minimal body — confirm required-field policy"
        else:
            st, detail = Status.NA, f"Status {code}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.MEDIUM if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "scenario_id": "api.openapi_schema_input",
                    "spec_fingerprint": inv.get("fingerprint") if inv.get("ok") else None,
                    "path": path,
                    "omitted_required": omitted,
                    "status": code,
                    "limitation": "Single synthetic POST — not fuzzing or injection testing",
                },
                affected=url,
                remediation="Validate required request fields server-side per schema.",
                verification="Omitting a required property must yield 400/422.",
            )
        )


@register
class ApiOpenapiSafeWriteCheck:
    check_id = "api.openapi_safe_write"
    title = "Gated safe write authorization (synthetic)"
    spec = CheckSpec(
        check_id="api.openapi_safe_write",
        title="Gated safe write authorization",
        category="APIT",
        permissions=["allow_api_probes", "allow_authenticated"],
        safe_policy="Only with allow_api_write_tests + test_environment + synthetic resource + reverse plan",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _openapi_gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        auth_blocked = _auth_gate(ctx, self.check_id, self.title)
        if auth_blocked:
            return auth_blocked
        cfg = ctx.auth_config
        allow_write = bool(
            getattr(ctx, "allow_api_write_tests", False) or cfg.get("allow_api_write_tests")
        )
        test_env = bool(cfg.get("test_environment") or cfg.get("isolated_test_environment"))
        write_path = cfg.get("safe_write_path")
        reverse_path = cfg.get("safe_write_cleanup_path") or write_path
        synthetic_body = cfg.get("safe_write_body")
        cleanup_body = cfg.get("safe_write_cleanup_body")
        if not allow_write:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Enable --allow-api-write-tests for synthetic write scenarios",
                    evidence={"gate": "allow_api_write_tests"},
                    affected=ctx.target_url,
                )
            )
        if not test_env:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Require test_environment=true for write tests",
                    evidence={"gate": "test_environment"},
                    affected=ctx.target_url,
                )
            )
        if not (write_path and isinstance(synthetic_body, dict) and isinstance(cleanup_body, dict)):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Need safe_write_path, safe_write_body, and safe_write_cleanup_body",
                    affected=ctx.target_url,
                )
            )
        if str(write_path).upper().startswith("DELETE") or cfg.get("safe_write_method", "POST").upper() == "DELETE":
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="DELETE write tests are not executed by Security Coach",
                    affected=ctx.target_url,
                )
            )
        role_low = ctx.roles.get("a") or ctx.roles.get("low") or {}
        role_owner = ctx.roles.get("owner") or ctx.roles.get("b") or role_low
        url = _join(_api_root(ctx), str(write_path))
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=str(exc),
                    affected=url,
                )
            )
        method = str(cfg.get("safe_write_method") or "POST").upper()
        # Low role attempt first
        low_resp = scoped_request(
            url,
            method=method,
            headers={**_role_headers(role_low), "Content-Type": "application/json"},
            body=json.dumps(synthetic_body).encode("utf-8"),
            max_body_bytes=512,
            allow_methods=("POST", "PUT", "PATCH"),
        )
        low_code = int(low_resp.get("status") or 0) if low_resp.get("ok") else None
        # Owner create
        owner_resp = scoped_request(
            url,
            method=method,
            headers={**_role_headers(role_owner), "Content-Type": "application/json"},
            body=json.dumps(synthetic_body).encode("utf-8"),
            max_body_bytes=512,
            allow_methods=("POST", "PUT", "PATCH"),
        )
        owner_code = int(owner_resp.get("status") or 0) if owner_resp.get("ok") else None
        cleanup = scoped_request(
            _join(_api_root(ctx), str(reverse_path)),
            method=str(cfg.get("safe_write_cleanup_method") or method).upper(),
            headers={**_role_headers(role_owner), "Content-Type": "application/json"},
            body=json.dumps(cleanup_body).encode("utf-8"),
            max_body_bytes=256,
            allow_methods=("POST", "PUT", "PATCH"),
        )
        cleanup_ok = bool(cleanup.get("ok") and int(cleanup.get("status") or 0) < 500)
        if low_code in (200, 201) and role_low is not role_owner:
            st, detail, sev = (
                Status.FAIL,
                "Low-privilege identity successfully performed synthetic write",
                Severity.CRITICAL,
            )
        elif low_code in (401, 403) and owner_code in (200, 201):
            st, detail, sev = (
                Status.PASS,
                "Low role denied write; owner write succeeded (synthetic)",
                Severity.INFO,
            )
        elif low_code in (401, 403) and owner_code in (401, 403):
            st, detail, sev = Status.MANUAL, "Both roles denied write — confirm configuration", Severity.INFO
        else:
            st, detail, sev = Status.MANUAL, f"Inconclusive write outcomes low={low_code} owner={owner_code}", Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail + ("" if cleanup_ok else " (cleanup uncertain)"),
                evidence={
                    "scenario_id": "api.openapi_safe_write",
                    "method": method,
                    "path": write_path,
                    "low_status": low_code,
                    "owner_status": owner_code,
                    "cleanup_status": cleanup.get("status"),
                    "cleanup_ok": cleanup_ok,
                    "test_environment": True,
                    "identity_low": sanitize_identity(role_low, default_id="low"),
                    "identity_owner": sanitize_identity(role_owner, default_id="owner"),
                    "limitation": "Synthetic allowlisted write only — not business transaction coverage",
                },
                affected=url,
                remediation="Authorize writes by role and ownership; reject unauthorized mutations.",
                verification="Low role must get 401/403 on synthetic write; cleanup must succeed.",
            )
        )
