"""Phase 17 — opt-in client-side / browser security probes (passive HTTP+DOM)."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..browser.engine import INERT_MARKER, run_browser_passive_assessment
from ..browser.safety import validate_browser_navigation
from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import scoped_request
from ..scope import ScopeError
from ._meta import map_for
from .base import CheckContext, CheckSpec, register


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    finding.execution_mode = ExecutionMode.AUTOMATED.value
    return finding


def _gate(ctx: CheckContext, check_id: str, title: str) -> Finding | None:
    blocked = ctx.browser_gate_blocked(check_id, title)
    return _enrich(blocked) if blocked else None


def _ensure_assessment(ctx: CheckContext):
    if ctx.session.get("browser_assessment"):
        return ctx.session["browser_assessment"]
    marker_param = str((ctx.auth_config or {}).get("browser_marker_param") or "q")
    assessment = run_browser_passive_assessment(
        ctx.target_url,
        marker_param=marker_param,
        prefer_playwright=ctx.prefer_playwright,
        fetch_script_bodies=bool((ctx.auth_config or {}).get("fetch_script_bodies")),
    )
    ctx.session["browser_assessment"] = assessment
    return assessment


@register
class BrowserDiscoveryCheck:
    check_id = "browser.discovery"
    title = "Client-side surface discovery"
    spec = CheckSpec(
        check_id="browser.discovery",
        title="Client-side surface discovery",
        category="browser",
        safe_policy="Passive HTML parse only — no clicks or form submits",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        surface = assessment.surface or {}
        if not surface.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR if surface.get("error") != "scope_denied" else Status.BLOCKED,
                    severity=Severity.MEDIUM,
                    detail=str(surface.get("detail") or surface.get("error") or "discovery_failed"),
                    evidence={"surface": surface, "backend": assessment.backend},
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
                    f"Discovered links={len(surface.get('links') or [])} "
                    f"forms={len(surface.get('forms') or [])} "
                    f"inputs={len(surface.get('inputs') or [])} "
                    f"inline_scripts={surface.get('inline_script_count')}"
                ),
                evidence={
                    "backend": assessment.backend,
                    "fingerprint": surface.get("fingerprint"),
                    "assessment_fingerprint": assessment.fingerprint,
                    "counts": {
                        "links": len(surface.get("links") or []),
                        "forms": len(surface.get("forms") or []),
                        "inputs": len(surface.get("inputs") or []),
                        "script_srcs": len(surface.get("script_srcs") or []),
                        "iframes": len(surface.get("iframes") or []),
                        "inline_scripts": surface.get("inline_script_count"),
                    },
                    "flows": (surface.get("script_analysis") or {}).get("flows"),
                    "limitation": surface.get("limitation"),
                    "confidence": "HIGH",
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserDomXssMarkerCheck:
    check_id = "browser.dom_xss_marker"
    title = "DOM/HTML XSS inert marker"
    spec = CheckSpec(
        check_id="browser.dom_xss_marker",
        title="DOM/HTML XSS inert marker",
        category="browser",
        safe_policy="Inert marker only — no alert()/script execution on live targets",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        surface = assessment.surface or {}
        analysis = (surface.get("script_analysis") or {}) if surface.get("ok") else {}
        flows = analysis.get("flows") or []
        marker = assessment.marker_probe or {}
        ctx_info = marker.get("context") or {}
        angle = marker.get("angle_context") or {}

        # FAIL only with unsafe HTML interpretation of marker OR angle unescaped + sink flow
        if angle.get("raw_unescaped_present") or angle.get("unsafe_html_interpretation"):
            st, detail, sev = (
                Status.FAIL,
                "Inert marker reflected into HTML markup context without safe encoding",
                Severity.HIGH,
            )
        elif ctx_info.get("unsafe_html_interpretation"):
            st, detail, sev = (
                Status.FAIL,
                "Marker observed in unsafe HTML context",
                Severity.HIGH,
            )
        elif flows and not (ctx_info.get("present") or angle.get("present")):
            st, detail, sev = (
                Status.MANUAL,
                "Source/sink co-occurrence in scripts without demonstrated marker reachability",
                Severity.MEDIUM,
            )
        elif ctx_info.get("present") and not ctx_info.get("unsafe_html_interpretation"):
            st, detail, sev = (
                Status.PASS,
                "Marker reflected as text/encoded — no unsafe HTML interpretation in this scenario",
                Severity.INFO,
            )
        elif not marker.get("ok") and marker.get("error"):
            st, detail, sev = Status.BLOCKED, str(marker.get("error")), Severity.INFO
        else:
            st, detail, sev = (
                Status.MANUAL,
                "No decisive XSS evidence for this route — limited passive coverage",
                Severity.INFO,
            )

        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "backend": assessment.backend,
                    "marker": INERT_MARKER,
                    "marker_contexts": ctx_info.get("contexts"),
                    "angle_contexts": angle.get("contexts"),
                    "flows": flows[:10],
                    "sinks": (analysis.get("sinks") or [])[:10],
                    "sources": (analysis.get("sources") or [])[:10],
                    "fingerprint": assessment.fingerprint,
                    "confidence": "MEDIUM" if st in {Status.PASS, Status.FAIL} else "LOW",
                    "limitation": (
                        "No arbitrary script execution on live targets; "
                        "DOM-only sinks without reflection stay MANUAL"
                    ),
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserHtmlInjectionCheck:
    check_id = "browser.html_injection"
    title = "HTML injection inert marker"
    spec = CheckSpec(
        check_id="browser.html_injection",
        title="HTML injection inert marker",
        category="browser",
        safe_policy="Angle-bracket inert marker; no event-handler execution",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        angle = (assessment.marker_probe or {}).get("angle_context") or {}
        if angle.get("raw_unescaped_present") or angle.get("unsafe_html_interpretation"):
            st, detail = Status.FAIL, "Unescaped HTML-shaped marker reflected into document"
        elif angle.get("present") and not angle.get("unsafe_html_interpretation"):
            st, detail = Status.PASS, "HTML-shaped marker encoded/safe in tested reflection"
        else:
            st, detail = Status.MANUAL, "No HTML injection evidence on this route"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "angle_context": angle,
                    "fingerprint": assessment.fingerprint,
                    "confidence": "MEDIUM" if st in {Status.PASS, Status.FAIL} else "LOW",
                    "limitation": "Single-parameter passive reflection only",
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserStorageKeysCheck:
    check_id = "browser.storage_keys"
    title = "Browser storage key inspection"
    spec = CheckSpec(
        check_id="browser.storage_keys",
        title="Browser storage key inspection",
        category="browser",
        safe_policy="Key names / classifications only — never store values",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        analysis = ((assessment.surface or {}).get("script_analysis") or {})
        keys = list(analysis.get("storage_keys") or [])
        pw = assessment.playwright or {}
        if pw.get("used"):
            keys = sorted(
                set(keys)
                | set(pw.get("localStorage_keys") or [])
                | set(pw.get("sessionStorage_keys") or [])
            )
        sensitive_names = [
            k
            for k in keys
            if any(
                s in k.lower()
                for s in ("token", "password", "secret", "session", "auth", "jwt", "refresh", "api_key")
            )
        ]
        if sensitive_names:
            st, detail = (
                Status.FAIL,
                f"Sensitive-named storage keys referenced ({len(sensitive_names)}) — values not stored",
            )
        elif keys:
            st, detail = Status.PASS, f"Storage keys observed ({len(keys)}); none classified sensitive by name"
        elif not pw.get("available") and ctx.prefer_playwright:
            st, detail = Status.BLOCKED, "Playwright preferred but not installed for live storage dump"
        else:
            st, detail = (
                Status.MANUAL,
                "No storage key references in inline scripts — install playwright extra for live key listing",
            )
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.MEDIUM if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "storage_keys": keys[:40],
                    "sensitive_key_names": sensitive_names[:20],
                    "playwright_used": bool(pw.get("used")),
                    "values_redacted": True,
                    "fingerprint": assessment.fingerprint,
                    "confidence": "MEDIUM" if keys else "LOW",
                    "limitation": "Name heuristics only; cookie flags covered by existing probes",
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserPostMessageCheck:
    check_id = "browser.postmessage"
    title = "postMessage listener safety"
    spec = CheckSpec(
        check_id="browser.postmessage",
        title="postMessage listener safety",
        category="browser",
        safe_policy="Static script inspection — does not message foreign origins",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        pm = ((assessment.surface or {}).get("script_analysis") or {}).get("postmessage") or {}
        listeners = int(pm.get("listeners") or 0)
        origin_ok = bool(pm.get("origin_check_observed"))
        wildcard = bool(pm.get("wildcard_target_origin"))
        if listeners and not origin_ok:
            st, detail = (
                Status.FAIL,
                "message listener(s) without observed origin validation in inline scripts",
            )
        elif wildcard and not listeners:
            st, detail = (
                Status.MANUAL,
                "postMessage wildcard targetOrigin observed — confirm impact before treating as FAIL",
            )
        elif listeners and origin_ok:
            st, detail = Status.PASS, "message listener(s) with origin check patterns observed"
        else:
            st, detail = Status.NA, "No postMessage listeners detected in inline scripts"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "postmessage": pm,
                    "fingerprint": assessment.fingerprint,
                    "confidence": "LOW",
                    "limitation": "Inline scripts only unless fetch_script_bodies enabled; no cross-origin messaging",
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserCspEffectiveCheck:
    check_id = "browser.csp_effective"
    title = "CSP header/meta correlation"
    spec = CheckSpec(
        check_id="browser.csp_effective",
        title="CSP header/meta correlation",
        category="browser",
        safe_policy="Correlates transport CSP with meta CSP — not a bypass oracle",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        surface = assessment.surface or {}
        header = bool(surface.get("csp_header_present"))
        meta = surface.get("meta_csp")
        report_only = bool(surface.get("csp_report_only"))
        if not header and not meta:
            st, detail = Status.FAIL, "No CSP header or meta policy observed on assessed page"
        elif report_only and not header:
            st, detail = Status.MANUAL, "CSP-Report-Only only — not enforced"
        elif header or meta:
            st, detail = (
                Status.PASS,
                "CSP present (header and/or meta) — quality still needs directive review (headers.csp)",
            )
        else:
            st, detail = Status.MANUAL, "CSP observation inconclusive"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.MEDIUM if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "csp_header_present": header,
                    "meta_csp_present": bool(meta),
                    "csp_report_only": report_only,
                    "fingerprint": assessment.fingerprint,
                    "confidence": "MEDIUM",
                    "limitation": "Presence ≠ effective XSS protection; correlate with headers.csp",
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserSourcemapCheck:
    check_id = "browser.sourcemap_exposure"
    title = "Client source map exposure"
    spec = CheckSpec(
        check_id="browser.sourcemap_exposure",
        title="Client source map exposure",
        category="browser",
        safe_policy="Detects sourceMappingURL references; does not fetch arbitrary external maps",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        maps = ((assessment.surface or {}).get("script_analysis") or {}).get("sourcemaps") or []
        if maps:
            st, detail = Status.FAIL, f"Source map references found in inline scripts ({len(maps)})"
        else:
            st, detail = Status.PASS, "No sourceMappingURL directives in inline scripts"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.LOW if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "sourcemap_refs": [m.split("?")[0][:120] for m in maps[:10]],
                    "fingerprint": assessment.fingerprint,
                    "confidence": "MEDIUM",
                    "limitation": "Does not download external map files outside scope",
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserOpenRedirectCheck:
    check_id = "browser.open_redirect"
    title = "Client-side URL redirect parameter"
    spec = CheckSpec(
        check_id="browser.open_redirect",
        title="Client-side URL redirect parameter",
        category="browser",
        safe_policy="Checks location assignment patterns + optional redirect param reflection",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        sources = ((assessment.surface or {}).get("script_analysis") or {}).get("sources") or []
        has_loc = any(s.get("source") in {"location.href", "location.hash", "location.search"} for s in sources)
        # Optional configured redirect param — only in-scope relative probe
        cfg = (ctx.auth_config or {}).get("browser_redirect_param")
        redirect_evidence: dict[str, Any] = {}
        if cfg:
            param = str(cfg)
            probe = "https://evil.example/sc-redirect"
            # We do NOT navigate there — only see if app redirects response Location out of scope
            parts = urlsplit(ctx.target_url)
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            q[param] = probe
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))
            try:
                validate_browser_navigation(ctx.target_url)
                resp = scoped_request(url, method="GET", max_body_bytes=2048, allow_methods=("GET",))
                redirect_evidence = {
                    "status": resp.get("status"),
                    "ok": resp.get("ok"),
                    "out_of_scope_probe": True,
                    "note": "External destination not followed; status/body only",
                }
                body = str(resp.get("body_snip") or "")
                if "evil.example" in body and ("location" in body.lower() or "http-equiv" in body.lower()):
                    return _enrich(
                        Finding(
                            check_id=self.check_id,
                            title=self.title,
                            status=Status.FAIL,
                            severity=Severity.MEDIUM,
                            detail="Redirect parameter reflected toward external host in document",
                            evidence={
                                "param": param,
                                "redirect_evidence": redirect_evidence,
                                "has_location_source": has_loc,
                                "fingerprint": assessment.fingerprint,
                                "confidence": "MEDIUM",
                            },
                            affected=ctx.target_url,
                        )
                    )
            except ScopeError as exc:
                redirect_evidence = {"error": str(exc)}

        if has_loc and not cfg:
            st, detail = (
                Status.MANUAL,
                "location.* sources in scripts — configure browser_redirect_param for active check",
            )
        elif not has_loc and not cfg:
            st, detail = Status.NA, "No location.* sources or redirect param configured"
        else:
            st, detail = Status.PASS, "Configured redirect param did not reflect external host in document"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.INFO,
                detail=detail,
                evidence={
                    "has_location_source": has_loc,
                    "redirect_evidence": redirect_evidence,
                    "fingerprint": assessment.fingerprint,
                    "confidence": "LOW",
                    "limitation": "Does not follow off-site redirects; client-only assignment needs Playwright for full proof",
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserWebsocketCheck:
    check_id = "browser.websocket"
    title = "WebSocket endpoint discovery"
    spec = CheckSpec(
        check_id="browser.websocket",
        title="WebSocket endpoint discovery",
        category="browser",
        safe_policy="Passive URL/scheme discovery — no message flood, fuzz, or state-changing frames",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        analysis = ((assessment.surface or {}).get("script_analysis") or {})
        urls = list(analysis.get("websocket_urls") or assessment.surface.get("websocket_urls") or [])
        meta = analysis.get("websocket") or {}
        schemes = list(meta.get("schemes") or [])
        insecure = "ws" in schemes and "wss" not in schemes
        if insecure and urls:
            st, detail = (
                Status.FAIL,
                f"Cleartext ws:// WebSocket endpoint(s) referenced ({len(urls)}) — no message traffic sent",
            )
        elif urls or int(meta.get("constructor_calls") or 0) > 0:
            st, detail = (
                Status.MANUAL,
                "WebSocket usage discovered — origin/auth validation requires manual confirmation",
            )
        else:
            st, detail = Status.NA, "No WebSocket constructor or URL references in inline scripts"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.MEDIUM if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={
                    "websocket_urls": urls[:20],
                    "websocket": meta,
                    "schemes": schemes,
                    "origin_hint_observed": bool(meta.get("origin_hint_observed")),
                    "fingerprint": assessment.fingerprint,
                    "confidence": "MEDIUM" if st == Status.FAIL else "LOW",
                    "limitation": (
                        "Discovery only — handshake success ≠ secure auth; "
                        "no origin-validation proof without meaningful evidence; "
                        "no message send/receive"
                    ),
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserServiceWorkerCheck:
    check_id = "browser.service_worker"
    title = "Service Worker registration discovery"
    spec = CheckSpec(
        check_id="browser.service_worker",
        title="Service Worker registration discovery",
        category="browser",
        safe_policy="Detect register()/scope/cache indicators — never unregister or clear live caches",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        assessment = _ensure_assessment(ctx)
        analysis = ((assessment.surface or {}).get("script_analysis") or {})
        workers = list(analysis.get("service_workers") or assessment.surface.get("service_workers") or [])
        meta = analysis.get("service_worker") or {}
        if workers:
            broad = [w for w in workers if (w.get("scope") or "/") in ("/", "/*", ".")]
            if broad and meta.get("cache_api_observed"):
                st, detail = (
                    Status.MANUAL,
                    "Service Worker registration with broad scope + Cache API — review caching of sensitive responses",
                )
            else:
                st, detail = (
                    Status.MANUAL,
                    f"Service Worker registration(s) found ({len(workers)}) — registration ≠ vulnerability",
                )
        elif int(meta.get("register_calls") or 0) > 0:
            st, detail = Status.MANUAL, "serviceWorker.register pattern observed without clear script URL"
        else:
            st, detail = Status.NA, "No Service Worker registration references in inline scripts"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.INFO,
                detail=detail,
                evidence={
                    "service_workers": workers[:20],
                    "service_worker": meta,
                    "fingerprint": assessment.fingerprint,
                    "confidence": "LOW",
                    "limitation": (
                        "Passive discovery only — does not unregister workers, clear caches, "
                        "or read private cached responses"
                    ),
                },
                affected=ctx.target_url,
            )
        )


@register
class BrowserWasmReconCheck:
    check_id = "browser.wasm_recon"
    title = "WebAssembly module discovery"
    spec = CheckSpec(
        check_id="browser.wasm_recon",
        title="WebAssembly module discovery",
        category="browser",
        safe_policy="Discover .wasm URLs and WebAssembly.* API usage — never instantiate modules",
    )

    def run(self, ctx: CheckContext) -> Finding:
        gated = _gate(ctx, self.check_id, self.title)
        if gated:
            return gated
        from ..browser.wasm_meta import peek_wasm_artifact

        assessment = _ensure_assessment(ctx)
        analysis = ((assessment.surface or {}).get("script_analysis") or {})
        modules = list(analysis.get("wasm_modules") or assessment.surface.get("wasm_modules") or [])
        meta = analysis.get("wasm") or {}
        peeks: list[dict[str, Any]] = []
        for murl in modules[:3]:
            peeks.append(peek_wasm_artifact(murl, base_url=ctx.target_url))
        if modules or int(meta.get("api_calls") or 0) > 0:
            st, detail = (
                Status.MANUAL,
                "WebAssembly references discovered — metadata only; no exploitability or memory-safety claims",
            )
        else:
            st, detail = Status.NA, "No .wasm URLs or WebAssembly.* API usage in inline scripts"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.INFO,
                detail=detail,
                evidence={
                    "wasm_modules": modules[:20],
                    "wasm": meta,
                    "artifact_peeks": peeks,
                    "fingerprint": assessment.fingerprint,
                    "confidence": "LOW",
                    "limitation": (
                        "Recon/discovery only — no WASM execution, no section disassembly, "
                        "no memory inspection"
                    ),
                },
                affected=ctx.target_url,
            )
        )
