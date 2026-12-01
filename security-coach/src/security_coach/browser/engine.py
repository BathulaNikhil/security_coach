"""Browser assessment runner — HTTP+DOM by default; Playwright optional."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_coach.probes.http import scoped_request
from security_coach.scope import ScopeError

from .availability import browser_backend_name, playwright_available
from .discovery import discover_client_surface
from .dom_analyze import html_context_for_marker
from .safety import validate_browser_navigation

INERT_MARKER = "SCXSSMARK7a3f"


@dataclass
class BrowserAssessment:
    backend: str
    page_url: str
    surface: dict[str, Any] = field(default_factory=dict)
    marker_probe: dict[str, Any] = field(default_factory=dict)
    playwright: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    fingerprint: str = ""


def _with_query(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[name] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


def run_browser_passive_assessment(
    target_url: str,
    *,
    marker_param: str = "q",
    prefer_playwright: bool = False,
    fetch_script_bodies: bool = False,
) -> BrowserAssessment:
    """
    Passive, read-only client-side assessment.

    Uses scoped HTTP + HTML analysis. Optional Playwright only inspects storage keys
    when installed and prefer_playwright=True — never dumps secret values.
    """
    backend = browser_backend_name(prefer_playwright=prefer_playwright)
    limitations = [
        "Default mode is passive HTTP+DOM — not full Chromium coverage",
        "No form submits, purchases, or administrative actions",
    ]
    try:
        validate_browser_navigation(target_url)
    except ScopeError as exc:
        return BrowserAssessment(
            backend=backend,
            page_url=target_url,
            surface={"ok": False, "error": "scope_denied", "detail": str(exc)},
            limitations=limitations + [str(exc)],
            fingerprint="scope_denied",
        )

    resp = scoped_request(target_url, method="GET", max_body_bytes=65536, allow_methods=("GET",))
    if not resp.get("ok"):
        return BrowserAssessment(
            backend=backend,
            page_url=target_url,
            surface={"ok": False, "error": resp.get("error"), "detail": resp.get("detail")},
            limitations=limitations,
            fingerprint="fetch_error",
        )

    html = str(resp.get("body_snip") or resp.get("text") or "")
    # scoped_request returns security_headers (subset) — enough for CSP correlation
    headers = resp.get("security_headers") or resp.get("headers") or {}
    if isinstance(headers, dict):
        hdrs = {str(k): str(v) for k, v in headers.items()}
    else:
        hdrs = {}

    surface = discover_client_surface(page_url=target_url, html=html, response_headers=hdrs)

    # Optional: fetch a few in-scope external scripts for sink analysis (bounded)
    if fetch_script_bodies and surface.get("ok"):
        from .dom_analyze import analyze_scripts_for_sinks

        bodies = list((surface.get("script_analysis") or {}).get("sinks") and [])  # placeholder
        script_texts: list[str] = []
        # Re-parse inline already done; add up to 3 external scripts
        for src in (surface.get("script_srcs") or [])[:3]:
            try:
                validate_browser_navigation(src)
                sresp = scoped_request(src, method="GET", max_body_bytes=32768, allow_methods=("GET",))
                if sresp.get("ok"):
                    script_texts.append(str(sresp.get("body_snip") or "")[:32000])
            except ScopeError:
                continue
        if script_texts:
            extra = analyze_scripts_for_sinks(script_texts)
            # merge lightly
            sa = surface.setdefault("script_analysis", {})
            sa["external_sinks"] = extra.get("sinks")
            sa["external_sources"] = extra.get("sources")
            sa["external_flows"] = extra.get("flows")
            _ = bodies

    marker_url = _with_query(target_url, marker_param, INERT_MARKER)
    marker_probe: dict[str, Any] = {"marker": INERT_MARKER, "param": marker_param}
    try:
        validate_browser_navigation(marker_url)
        mresp = scoped_request(marker_url, method="GET", max_body_bytes=65536, allow_methods=("GET",))
        mhtml = str(mresp.get("body_snip") or "")
        marker_probe["status"] = mresp.get("status")
        marker_probe["ok"] = bool(mresp.get("ok"))
        marker_probe["context"] = html_context_for_marker(mhtml, INERT_MARKER)
        # Also test a markup-shaped inert probe that should remain text if encoded
        angle_marker = f"<{INERT_MARKER}>"
        angle_url = _with_query(target_url, marker_param, angle_marker)
        validate_browser_navigation(angle_url)
        aresp = scoped_request(angle_url, method="GET", max_body_bytes=65536, allow_methods=("GET",))
        ahtml = str(aresp.get("body_snip") or "")
        marker_probe["angle_context"] = html_context_for_marker(ahtml, INERT_MARKER)
        if angle_marker in ahtml or f"<{INERT_MARKER}" in ahtml:
            marker_probe["angle_context"]["raw_unescaped_present"] = True
        else:
            marker_probe["angle_context"]["raw_unescaped_present"] = False
    except ScopeError as exc:
        marker_probe["error"] = str(exc)

    pw_meta: dict[str, Any] = {"available": playwright_available(), "used": False}
    if prefer_playwright and playwright_available():
        try:
            pw_meta = {**pw_meta, **_playwright_storage_keys(target_url), "used": True}
        except Exception as exc:  # noqa: BLE001
            pw_meta["error"] = str(exc)[:200]
            limitations.append("playwright_storage_inspect_failed")
    elif prefer_playwright:
        limitations.append("playwright_not_installed")

    fp = hashlib.sha256(
        f"{backend}|{surface.get('fingerprint')}|{marker_probe.get('context')}".encode()
    ).hexdigest()[:32]

    return BrowserAssessment(
        backend=backend,
        page_url=target_url,
        surface=surface,
        marker_probe=marker_probe,
        playwright=pw_meta,
        limitations=limitations,
        fingerprint=fp,
    )


def _playwright_storage_keys(url: str) -> dict[str, Any]:
    """Read storage *keys* only via Playwright — values never returned."""
    from playwright.sync_api import sync_playwright  # type: ignore

    validate_browser_navigation(url)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(java_script_enabled=True)
            # Block out-of-scope via route
            origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"

            def _route(route: Any) -> None:  # noqa: ANN401
                req_url = route.request.url
                try:
                    validate_browser_navigation(req_url)
                    route.continue_()
                except ScopeError:
                    route.abort()

            context.route("**/*", _route)
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=15000)
            keys = page.evaluate(
                """() => ({
                  local: Object.keys(localStorage || {}),
                  session: Object.keys(sessionStorage || {})
                })"""
            )
            return {
                "localStorage_keys": list((keys or {}).get("local") or [])[:40],
                "sessionStorage_keys": list((keys or {}).get("session") or [])[:40],
                "origin": origin,
                "values_redacted": True,
            }
        finally:
            browser.close()
