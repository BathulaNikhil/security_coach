"""Safe negative — outbound HTTP to a fixed allowlisted host."""

from urllib.request import urlopen


def fetch_status() -> bytes:
    # Fixed URL — not user-controlled
    with urlopen("https://example.com/health", timeout=2) as resp:  # nosec B310
        return resp.read(64)
