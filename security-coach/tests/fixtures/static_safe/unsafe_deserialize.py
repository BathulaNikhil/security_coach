"""Safe negative — JSON instead of pickle."""

import json


def load_payload(raw: str) -> dict:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("expected object")
    return data
