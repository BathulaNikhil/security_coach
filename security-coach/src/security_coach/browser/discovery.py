"""Bounded client-side surface discovery from HTML (no form submits)."""

from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import urlparse

from .dom_analyze import _SurfaceParser, analyze_scripts_for_sinks
from .safety import filter_in_scope_urls


def discover_client_surface(
    *,
    page_url: str,
    html: str,
    response_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    parser = _SurfaceParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception as exc:  # noqa: BLE001 — malformed HTML still yields partial surface
        return {
            "ok": False,
            "error": "html_parse_error",
            "detail": str(exc)[:200],
            "page_url": page_url,
        }

    base = page_url
    links = filter_in_scope_urls(parser.links, base_url=base, limit=40)
    script_srcs = filter_in_scope_urls(parser.script_srcs, base_url=base, limit=30)
    iframes = filter_in_scope_urls(parser.iframes, base_url=base, limit=10)
    analysis = analyze_scripts_for_sinks(parser.scripts_inline)

    hdrs = {str(k).lower(): str(v) for k, v in (response_headers or {}).items()}
    csp_header = hdrs.get("content-security-policy") or hdrs.get("content-security-policy-report-only")
    csp_report_only = bool(hdrs.get("content-security-policy-report-only")) and not bool(
        hdrs.get("content-security-policy")
    )

    fingerprint = hashlib.sha256(
        f"{urlparse(page_url).path}|{len(links)}|{len(parser.forms)}|{analysis['fingerprint']}".encode()
    ).hexdigest()[:32]

    return {
        "ok": True,
        "page_url": page_url,
        "origin": f"{urlparse(page_url).scheme}://{urlparse(page_url).netloc}",
        "links": links,
        "forms": parser.forms[:20],
        "inputs": parser.inputs[:40],
        "script_srcs": script_srcs,
        "inline_script_count": len(parser.scripts_inline),
        "iframes": iframes,
        "meta_csp": parser.meta_csp,
        "csp_header_present": bool(csp_header),
        "csp_report_only": csp_report_only,
        "script_analysis": analysis,
        "websocket_urls": analysis.get("websocket_urls") or [],
        "service_workers": analysis.get("service_workers") or [],
        "wasm_modules": analysis.get("wasm_modules") or [],
        "fingerprint": fingerprint,
        "limitation": (
            "Passive HTML discovery — no clicks, form submits, or JS execution; "
            "external script bodies fetched only when explicitly requested and in-scope."
        ),
    }
