"""Optional Playwright detection — never required for core assessments."""

from __future__ import annotations


def playwright_available() -> bool:
    try:
        import playwright  # noqa: F401

        return True
    except Exception:  # noqa: BLE001
        return False


def browser_backend_name(*, prefer_playwright: bool = False) -> str:
    if prefer_playwright and playwright_available():
        return "playwright_chromium"
    return "http_dom"
