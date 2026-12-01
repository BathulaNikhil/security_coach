"""Safe negative — path join without user-controlled open."""

from pathlib import Path


def load_config() -> str:
    base = Path(__file__).resolve().parent
    return (base / "config.json").read_text(encoding="utf-8")
