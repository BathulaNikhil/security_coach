"""HTML/DOM and script source→sink heuristics (no arbitrary JS execution)."""

from __future__ import annotations

import hashlib
import re
from html.parser import HTMLParser
from typing import Any

_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("innerHTML", re.compile(r"\.innerHTML\s*=")),
    ("outerHTML", re.compile(r"\.outerHTML\s*=")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"document\.write(?:ln)?\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function", re.compile(r"\bnew\s+Function\s*\(")),
    ("setTimeout_string", re.compile(r"\bsetTimeout\s*\(\s*[`'\"]")),
    ("setInterval_string", re.compile(r"\bsetInterval\s*\(\s*[`'\"]")),
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("v-html", re.compile(r"\bv-html\b")),
    ("[innerHTML]", re.compile(r"\[innerHTML\]")),
]

_SOURCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("location.hash", re.compile(r"location\.hash")),
    ("location.search", re.compile(r"location\.search")),
    ("location.href", re.compile(r"location\.href")),
    ("document.referrer", re.compile(r"document\.referrer")),
    ("window.name", re.compile(r"window\.name")),
    ("postMessage", re.compile(r"addEventListener\s*\(\s*['\"]message['\"]")),
    ("localStorage", re.compile(r"localStorage\.(?:getItem|setItem)")),
    ("sessionStorage", re.compile(r"sessionStorage\.(?:getItem|setItem)")),
    ("URLSearchParams", re.compile(r"URLSearchParams")),
]

_ORIGIN_CHECK = re.compile(
    r"event\.origin|e\.origin|origin\s*===|origin\s*==|trustedOrigins|allowedOrigins",
    re.I,
)
_POSTMESSAGE_WILDCARD = re.compile(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]")
_STORAGE_SET = re.compile(
    r"(localStorage|sessionStorage)\.setItem\s*\(\s*['\"]([^'\"]+)['\"]"
)
_SOURCEMAP = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)")
_WS_URL = re.compile(
    r"""['"]((?:wss?|https?)://[^'"]+|/(?:[^'"]*websocket[^'"]*|[^'"]*ws[^'"]*))['"]""",
    re.I,
)
_WS_CTOR = re.compile(r"\bnew\s+WebSocket\s*\(", re.I)
_WS_ORIGIN_HINT = re.compile(r"WebSocket.*?origin|origin.*?WebSocket", re.I | re.S)
_SW_REGISTER = re.compile(
    r"""navigator\.serviceWorker\.register\s*\(\s*['"]([^'"]+)['"](?:\s*,\s*\{([^}]*)\})?""",
    re.I,
)
_SW_CACHE = re.compile(r"\bcaches\.(?:open|match|put|add(?:All)?)\s*\(", re.I)
_SW_MESSAGE = re.compile(r"addEventListener\s*\(\s*['\"]message['\"]", re.I)
_WASM_URL = re.compile(r"""['"]([^'"]+\.wasm(?:\?[^'"]*)?)['"]""", re.I)
_WASM_API = re.compile(
    r"WebAssembly\.(?:instantiate(?:Streaming)?|compile(?:Streaming)?|validate)\s*\(",
    re.I,
)
_WASM_FETCH = re.compile(r"fetch\s*\(\s*['\"]([^'\"]+\.wasm[^'\"]*)['\"]", re.I)


def analyze_scripts_for_sinks(scripts: list[str]) -> dict[str, Any]:
    sinks: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    storage_keys: list[str] = []
    postmessage: dict[str, Any] = {
        "listeners": 0,
        "origin_check_observed": False,
        "wildcard_target_origin": False,
    }
    sourcemaps: list[str] = []
    websocket_urls: list[str] = []
    websocket_meta: dict[str, Any] = {
        "constructor_calls": 0,
        "origin_hint_observed": False,
        "schemes": [],
    }
    service_workers: list[dict[str, Any]] = []
    sw_meta: dict[str, Any] = {
        "register_calls": 0,
        "cache_api_observed": False,
        "message_handler_observed": False,
    }
    wasm_modules: list[str] = []
    wasm_meta: dict[str, Any] = {
        "api_calls": 0,
        "fetch_refs": [],
    }

    for idx, text in enumerate(scripts):
        if not isinstance(text, str) or not text.strip():
            continue
        for name, pat in _SINK_PATTERNS:
            if pat.search(text):
                sinks.append({"sink": name, "script_index": idx, "confidence": "LOW"})
        for name, pat in _SOURCE_PATTERNS:
            if pat.search(text):
                sources.append({"source": name, "script_index": idx, "confidence": "LOW"})
        if re.search(r"addEventListener\s*\(\s*['\"]message['\"]", text):
            postmessage["listeners"] += 1
            if _ORIGIN_CHECK.search(text):
                postmessage["origin_check_observed"] = True
        if _POSTMESSAGE_WILDCARD.search(text):
            postmessage["wildcard_target_origin"] = True
        for m in _STORAGE_SET.finditer(text):
            storage_keys.append(m.group(2))
        for m in _SOURCEMAP.finditer(text):
            sourcemaps.append(m.group(1)[:200])

        # Phase 18 — WebSocket / Service Worker / WASM discovery (passive)
        websocket_meta["constructor_calls"] += len(_WS_CTOR.findall(text))
        if _WS_ORIGIN_HINT.search(text):
            websocket_meta["origin_hint_observed"] = True
        for m in _WS_URL.finditer(text):
            u = m.group(1)[:200]
            if "ws" in u.lower() or u.lower().startswith("ws"):
                websocket_urls.append(u)
        for m in _SW_REGISTER.finditer(text):
            sw_meta["register_calls"] += 1
            scope = None
            opts = m.group(2) or ""
            sm = re.search(r"""scope\s*:\s*['"]([^'"]+)['"]""", opts)
            if sm:
                scope = sm.group(1)[:120]
            service_workers.append(
                {
                    "script_url": m.group(1)[:200],
                    "scope": scope,
                    "script_index": idx,
                }
            )
        if _SW_CACHE.search(text):
            sw_meta["cache_api_observed"] = True
        if _SW_MESSAGE.search(text) and (
            "serviceWorker" in text or "clients." in text or "self." in text
        ):
            sw_meta["message_handler_observed"] = True
        wasm_meta["api_calls"] += len(_WASM_API.findall(text))
        for m in _WASM_URL.finditer(text):
            wasm_modules.append(m.group(1)[:200])
        for m in _WASM_FETCH.finditer(text):
            wasm_meta["fetch_refs"].append(m.group(1)[:200])

    schemes = sorted(
        {
            ("wss" if u.lower().startswith("wss:") else "ws" if u.lower().startswith("ws:") else "http_like")
            for u in websocket_urls
        }
    )
    websocket_meta["schemes"] = schemes

    # Correlate: same script index with both source and sink → heuristic flow
    flows: list[dict[str, Any]] = []
    by_script: dict[int, dict[str, list[str]]] = {}
    for s in sources:
        by_script.setdefault(s["script_index"], {"sources": [], "sinks": []})["sources"].append(
            s["source"]
        )
    for s in sinks:
        by_script.setdefault(s["script_index"], {"sources": [], "sinks": []})["sinks"].append(
            s["sink"]
        )
    for script_index, pair in by_script.items():
        if pair["sources"] and pair["sinks"]:
            flows.append(
                {
                    "script_index": script_index,
                    "sources": sorted(set(pair["sources"])),
                    "sinks": sorted(set(pair["sinks"])),
                    "confidence": "LOW",
                    "limitation": "Same-script co-occurrence — not confirmed data flow",
                }
            )

    return {
        "sinks": sinks[:40],
        "sources": sources[:40],
        "flows": flows[:20],
        "storage_keys": sorted(set(storage_keys))[:40],
        "postmessage": postmessage,
        "sourcemaps": sourcemaps[:20],
        "websocket_urls": sorted(set(websocket_urls))[:20],
        "websocket": websocket_meta,
        "service_workers": service_workers[:20],
        "service_worker": sw_meta,
        "wasm_modules": sorted(set(wasm_modules + list(wasm_meta.get("fetch_refs") or [])))[:20],
        "wasm": {
            "api_calls": wasm_meta["api_calls"],
            "fetch_refs": list(dict.fromkeys(wasm_meta["fetch_refs"]))[:20],
        },
        "fingerprint": hashlib.sha256(
            f"{sorted({s['sink'] for s in sinks})}|{sorted({s['source'] for s in sources})}".encode()
        ).hexdigest()[:32],
    }


def html_context_for_marker(html: str, marker: str) -> dict[str, Any]:
    """Classify how an inert marker appears in HTML (text vs markup context)."""
    if not marker or marker not in (html or ""):
        return {
            "present": False,
            "contexts": [],
            "unsafe_html_interpretation": False,
            "confidence": "HIGH",
        }
    contexts: list[str] = []
    # Attribute breakout / tag injection heuristics (marker itself is inert alphanumeric)
    if re.search(rf"<[^>]*{re.escape(marker)}[^>]*>", html):
        contexts.append("inside_tag")
    if re.search(rf"<\s*{re.escape(marker)}\b", html, re.I):
        contexts.append("as_tag_name")
    if re.search(rf"on\w+\s*=\s*['\"][^'\"]*{re.escape(marker)}", html, re.I):
        contexts.append("event_handler_attr")
    if re.search(rf"<script[^>]*>[^<]*{re.escape(marker)}", html, re.I):
        contexts.append("script_block")
    # Raw angle-bracket payload reflection (if operator used richer marker in fixtures)
    if "&lt;" + marker in html or marker in html:
        # Check unescaped angle brackets adjacent — fixture may use SCXSSMARK
        if f"<{marker}" in html or f"{marker}>" in html:
            contexts.append("raw_angle_adjacent")
    if not contexts:
        contexts.append("text_or_encoded")

    unsafe = bool(
        set(contexts)
        & {"inside_tag", "as_tag_name", "event_handler_attr", "script_block", "raw_angle_adjacent"}
    )
    return {
        "present": True,
        "contexts": contexts,
        "unsafe_html_interpretation": unsafe,
        "confidence": "MEDIUM" if unsafe else "HIGH",
        "limitation": "Inert marker analysis — no script execution on live targets",
    }


class _SurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts_inline: list[str] = []
        self.script_srcs: list[str] = []
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.inputs: list[dict[str, str]] = []
        self.iframes: list[str] = []
        self.meta_csp: str | None = None
        self._in_script = False
        self._script_buf: list[str] = []
        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k: (v or "") for k, v in attrs}
        if tag == "script":
            src = ad.get("src")
            if src:
                self.script_srcs.append(src)
            else:
                self._in_script = True
                self._script_buf = []
        elif tag == "a" and ad.get("href"):
            self.links.append(ad["href"])
        elif tag == "form":
            self._current_form = {
                "action": ad.get("action") or "",
                "method": (ad.get("method") or "get").upper(),
            }
            self.forms.append(self._current_form)
        elif tag in {"input", "textarea", "select"}:
            self.inputs.append(
                {"tag": tag, "name": ad.get("name") or "", "type": ad.get("type") or "text"}
            )
        elif tag == "iframe" and ad.get("src"):
            self.iframes.append(ad["src"])
        elif tag == "meta":
            http_equiv = (ad.get("http-equiv") or "").lower()
            if http_equiv == "content-security-policy":
                self.meta_csp = ad.get("content") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            self.scripts_inline.append("".join(self._script_buf))
            self._in_script = False
            self._script_buf = []
        if tag == "form":
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
