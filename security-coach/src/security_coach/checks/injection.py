"""Phase 16 — safe dynamic injection indicator probes (no exploit fuzzing)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ..injection.discovery import merge_discovered_inputs
from ..injection.scenarios import build_injection_scenarios, sql_error_signatures
from ..models import ExecutionMode, Finding, Severity, Status
from ..openapi.runtime import load_inventory_for_ctx
from ..probes.http import scoped_request
from ..scope import ScopeError, assert_in_scope
from ._meta import map_for
from .base import CheckContext, CheckSpec, register


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj).encode("utf-8")



def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    finding.execution_mode = ExecutionMode.AUTOMATED.value
    return finding


def _root(ctx: CheckContext) -> str:
    return str(ctx.api_base or ctx.auth_config.get("api_base") or ctx.target_url).rstrip("/")


def _join(base: str, path: str) -> str:
    if path.startswith("http"):
        return path
    return urljoin(base + "/", path.lstrip("/"))


def _gate(ctx: CheckContext, check_id: str, title: str) -> Finding | None:
    blocked = ctx.api_gate_blocked(check_id, title)
    if blocked:
        return _enrich(blocked)
    return None


def _headers(ctx: CheckContext) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    tok = ctx.credentials.get("token")
    if tok:
        hdrs["Authorization"] = f"Bearer {tok}"
    role = (ctx.roles or {}).get("a") or (ctx.roles or {}).get("owner") or {}
    if role.get("token") and "Authorization" not in hdrs:
        hdrs["Authorization"] = f"Bearer {role['token']}"
    return hdrs


def _apply_input(url: str, method: str, inp: dict[str, Any], value: Any) -> tuple[str, dict | None, dict]:
    """Build request URL/body for a single harmless value. Returns url, json_body, headers extras."""
    loc = inp.get("location")
    name = str(inp.get("name") or "q")
    headers: dict[str, str] = {}
    body = None
    if loc == "query":
        parts = urlsplit(url)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        q[name] = str(value)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))
    elif loc == "path":
        # Replace {name} or append — only if template present
        if "{" + name + "}" in url or "{" + name + "}" in str(inp.get("path")):
            path = str(inp.get("path") or "").replace("{" + name + "}", str(value))
            url = _join(_root_from_url(url), path)
        else:
            # Do not invent path semantics — leave as query fallback
            parts = urlsplit(url)
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            q[name] = str(value)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))
    elif loc == "body":
        body = {name: value}
        headers["Content-Type"] = "application/json"
    elif loc == "header":
        headers[name] = str(value)
    else:
        parts = urlsplit(url)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        q[name] = str(value)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))
    return url, body, headers


def _root_from_url(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


@register
class InjInputDiscoveryCheck:
    check_id = "inj.input_discovery"
    title = "Injection input discovery"
    spec = CheckSpec(
        check_id="inj.input_discovery",
        title="Injection input discovery",
        category="injection",
        safe_policy="OpenAPI/config inventory only — no payloads",
        expected_evidence=["input_count", "sources"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        inv = load_inventory_for_ctx(ctx)
        merged = merge_discovered_inputs(inv, ctx.auth_config)
        ctx.session["discovered_inputs"] = merged
        scenarios = build_injection_scenarios(merged.get("inputs") or [], limit=12)
        ctx.session["injection_scenarios"] = scenarios
        st = Status.PASS if merged["input_count"] else Status.BLOCKED
        detail = (
            f"Discovered {merged['input_count']} inputs; {len(scenarios)} bounded scenarios prepared"
            if merged["input_count"]
            else "No OpenAPI/config inputs — provide --openapi or injection_inputs"
        )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.INFO,
                detail=detail,
                evidence={
                    "input_count": merged["input_count"],
                    "sources": merged.get("sources"),
                    "scenario_count": len(scenarios),
                    "scenario_fingerprints": [s.get("fingerprint") for s in scenarios[:12]],
                    "limitation": merged.get("limitation"),
                    "confidence": "HIGH",
                },
                affected=ctx.target_url,
            )
        )


@register
class InjSqlIndicatorCheck:
    check_id = "inj.sql_indicator"
    title = "SQL injection indicator (safe)"
    spec = CheckSpec(
        check_id="inj.sql_indicator",
        title="SQL injection indicator (safe)",
        category="injection",
        safe_policy="Single quote / benign token only; no UNION/time/stacked queries",
        expected_evidence=["sql_signatures", "status", "scenario_id"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        cfg = (ctx.auth_config or {}).get("sql_probe") or {}
        scenarios: list[dict[str, Any]] = []
        # Explicit sql_probe always wins (deterministic lab / operator intent)
        if cfg.get("path"):
            scenarios = [
                {
                    "scenario_id": "sql_cfg",
                    "family": "sql_indicator",
                    "method": cfg.get("method") or "GET",
                    "path": cfg["path"],
                    "location": cfg.get("location") or "query",
                    "name": cfg.get("name") or "q",
                    "test_value": cfg.get("value") or "'",
                    "fingerprint": "cfg",
                    "input_id": "cfg",
                }
            ]
        else:
            if "discovered_inputs" not in ctx.session:
                InjInputDiscoveryCheck().run(ctx)
            scenarios = [
                s
                for s in (ctx.session.get("injection_scenarios") or [])
                if s.get("family") == "sql_indicator"
            ]
        if not scenarios:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="No SQL-indicator scenario or sql_probe.path configured",
                    evidence={"gate": "missing_sql_scenario"},
                    affected=ctx.target_url,
                )
            )
        sc = scenarios[0]
        method = str(sc.get("method") or "GET").upper()
        path = str(sc.get("path") or "/")
        # Fill simple path templates with harmless id before quote probe on query
        safe_path = path
        for token in ("{id}", "{Id}", "{ID}"):
            if token in safe_path:
                safe_path = safe_path.replace(token, "1")
        url = _join(_root(ctx), safe_path)
        inp = {
            "location": sc.get("location") or "query",
            "name": sc.get("name") or "q",
            "path": path,
        }
        url, body, extra_hdrs = _apply_input(url, method, inp, sc.get("test_value") or "'")
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=f"Out of scope: {exc}",
                    evidence={"gate": "scope"},
                    affected=url,
                )
            )
        headers = {**_headers(ctx), **extra_hdrs}
        try:
            resp = scoped_request(
                url,
                method=method if method in {"GET", "POST", "HEAD"} else "GET",
                headers=headers,
                body=_json_bytes(body) if (method == "POST" and body is not None) else None,
                max_body_bytes=4096,
            )
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(exc)[:200],
                    affected=url,
                )
            )
        body_snip = str(resp.get("body_snip") or resp.get("text") or "")[:2000]
        sigs = sql_error_signatures(body_snip)
        code = resp.get("status")
        # Conservative: SQL error disclosure with quote probe → FAIL for disclosure-backed indicator
        # (not claimed as full exploitable SQLi / data extraction)
        if sigs:
            st, detail, sev = (
                Status.FAIL,
                "Database error signature reflected for untrusted quote probe (unsafe query handling / disclosure)",
                Severity.HIGH,
            )
        elif code and int(code) in {400, 404, 422}:
            st, detail, sev = Status.PASS, f"Quote probe rejected/handled without SQL disclosure ({code})", Severity.INFO
        elif code and int(code) == 500 and not sigs:
            st, detail, sev = Status.MANUAL, "HTTP 500 without SQL signature — not automatic injection", Severity.MEDIUM
        else:
            st, detail, sev = Status.MANUAL, f"No SQL disclosure (status {code}); not proof of safety", Severity.INFO
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": sc.get("scenario_id"),
                    "fingerprint": sc.get("fingerprint"),
                    "status": code,
                    "sql_signatures": sigs,
                    "input_id": sc.get("input_id"),
                    "family": "sql_indicator",
                    "confidence": "HIGH" if sigs else "LOW",
                    "limitation": "No UNION/time/stacked/blind payloads; disclosure≠full exploit proof",
                },
                affected=url.split("?", 1)[0],
            )
        )


@register
class InjNosqlIndicatorCheck:
    check_id = "inj.nosql_indicator"
    title = "NoSQL operator indicator (safe)"
    spec = CheckSpec(
        check_id="inj.nosql_indicator",
        title="NoSQL operator indicator (safe)",
        category="injection",
        safe_policy="Unexpected JSON operator property only; no auth bypass extraction",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        cfg = (ctx.auth_config or {}).get("nosql_probe") or {}
        path = cfg.get("path") or ctx.auth_config.get("api_post_path")
        if not path:
            if "discovered_inputs" not in ctx.session:
                InjInputDiscoveryCheck().run(ctx)
            body_inputs = [
                i
                for i in (ctx.session.get("discovered_inputs") or {}).get("inputs") or []
                if i.get("location") == "body" and i.get("method") == "POST"
            ]
            if body_inputs:
                path = body_inputs[0].get("path")
        if not path:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="No JSON POST path for NoSQL operator probe",
                    evidence={"gate": "missing_nosql_path"},
                    affected=ctx.target_url,
                )
            )
        url = _join(_root(ctx), str(path))
        try:
            assert_in_scope(url)
        except ScopeError as exc:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=str(exc)[:200],
                    affected=url,
                )
            )
        payload = {"name": "sc", "$gt": ""}
        try:
            resp = scoped_request(
                url,
                method="POST",
                headers={**_headers(ctx), "Content-Type": "application/json"},
                body=_json_bytes(payload),
                max_body_bytes=4096,
            )
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(exc)[:200],
                    affected=url,
                )
            )
        code = resp.get("status")
        body_snip = str(resp.get("body_snip") or "")[:1500]
        # Acceptance of $gt alone is MANUAL — not confirmed NoSQL injection
        if code and int(code) in {400, 415, 422}:
            st, detail = Status.PASS, f"Operator-like property rejected ({code})"
        elif code and 200 <= int(code) < 300 and "$gt" in body_snip:
            st, detail = (
                Status.MANUAL,
                "Operator property echoed/accepted — confirm query interpretation before FAIL",
            )
        elif code and 200 <= int(code) < 300:
            st, detail = (
                Status.MANUAL,
                "Unexpected property may have been accepted — not automatic NoSQL injection",
            )
        else:
            st, detail = Status.MANUAL, f"Inconclusive NoSQL indicator status {code}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.INFO if st == Status.PASS else Severity.MEDIUM,
                detail=detail,
                evidence={
                    "family": "nosql_indicator",
                    "status": code,
                    "operator_property": "$gt",
                    "confidence": "LOW",
                    "limitation": "No auth-bypass/data-extraction payloads; backend tech may be unknown",
                },
                affected=url,
            )
        )


@register
class InjPathTraversalSafeCheck:
    check_id = "inj.path_traversal_safe"
    title = "Path traversal containment (synthetic)"
    spec = CheckSpec(
        check_id="inj.path_traversal_safe",
        title="Path traversal containment (synthetic)",
        category="injection",
        safe_policy="Synthetic fixture files only — never read system paths",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        cfg = (ctx.auth_config or {}).get("path_traversal_fixture") or {}
        if not cfg.get("path") or not cfg.get("allowed_name"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Requires path_traversal_fixture.path + allowed_name (+ optional deny_name)",
                    evidence={"gate": "missing_synthetic_file_fixture"},
                    affected=ctx.target_url,
                )
            )
        base_path = str(cfg["path"])
        param = str(cfg.get("param") or "file")
        allowed = str(cfg["allowed_name"])
        deny = str(cfg.get("deny_name") or "../etc/passwd")
        # Only request synthetic allow name and a traversal-shaped deny name; compare markers
        results = {}
        for label, value in (("allowed", allowed), ("deny", deny)):
            url = _join(_root(ctx), base_path)
            parts = urlsplit(url)
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            q[param] = value
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))
            try:
                assert_in_scope(url)
                resp = scoped_request(url, method="GET", headers=_headers(ctx), max_body_bytes=2048)
            except Exception as exc:  # noqa: BLE001
                return _enrich(
                    Finding(
                        check_id=self.check_id,
                        title=self.title,
                        status=Status.ERROR,
                        severity=Severity.MEDIUM,
                        detail=str(exc)[:200],
                        affected=url.split("?", 1)[0],
                    )
                )
            marker = str(cfg.get("allowed_marker") or "SECURITY_COACH_FIXTURE")
            body = str(resp.get("body_snip") or "")
            results[label] = {
                "status": resp.get("status"),
                "marker_present": marker in body,
                "body_class": "fixture" if marker in body else "other",
            }
        allow_ok = results["allowed"]["marker_present"]
        deny_leaked = results["deny"]["marker_present"] is False and results["deny"].get("status") == 200
        # FAIL only if deny path returns a different sensitive marker configured
        sensitive = str(cfg.get("deny_sensitive_marker") or "")
        deny_body_has_sensitive = False
        # Re-check not stored — use status + optional marker only
        if sensitive:
            # We didn't keep body; conservative MANUAL if deny returned 200 without fixture marker
            deny_body_has_sensitive = bool(results["deny"]["status"] == 200 and not results["deny"]["marker_present"])
        if allow_ok and results["deny"]["status"] in {400, 403, 404}:
            st, detail = Status.PASS, "Synthetic allow served; traversal-shaped name denied"
        elif allow_ok and deny_leaked and cfg.get("deny_must_fail"):
            st, detail = Status.FAIL, "Traversal-shaped name returned success contrary to fixture policy"
        elif sensitive and deny_body_has_sensitive and cfg.get("deny_must_fail"):
            st, detail = Status.FAIL, "Traversal-shaped name escaped synthetic boundary (policy marker)"
        elif not allow_ok:
            st, detail = Status.BLOCKED, "Allowed synthetic fixture marker not observed — check fixture setup"
        else:
            st, detail = Status.MANUAL, "Traversal responses inconclusive without deny_must_fail policy"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "family": "path_traversal",
                    "results": results,
                    "param": param,
                    "confidence": "MEDIUM" if st in {Status.PASS, Status.FAIL} else "LOW",
                    "limitation": "Never reads arbitrary system files; synthetic fixtures only",
                },
                affected=_join(_root(ctx), base_path),
            )
        )
