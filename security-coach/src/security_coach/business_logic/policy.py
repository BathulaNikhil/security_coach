"""Load explicit business-logic policies — never infer universal rules."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def load_business_policy(auth_config: dict[str, Any] | None) -> dict[str, Any]:
    cfg = auth_config or {}
    raw = cfg.get("business_logic") or cfg.get("busl_policy") or {}
    if not isinstance(raw, dict):
        return {"configured": False, "error": "business_logic_not_object"}
    workflow = raw.get("workflow") if isinstance(raw.get("workflow"), dict) else {}
    transaction = raw.get("transaction") if isinstance(raw.get("transaction"), dict) else {}
    replay = raw.get("replay") if isinstance(raw.get("replay"), dict) else {}
    ownership = raw.get("ownership") if isinstance(raw.get("ownership"), dict) else {}
    configured = any([workflow, transaction, replay, ownership])
    return {
        "configured": configured,
        "test_environment": bool(
            cfg.get("test_environment") or cfg.get("isolated_test_environment") or raw.get("test_environment")
        ),
        "allow_writes": bool(cfg.get("allow_api_write_tests") or raw.get("allow_writes")),
        "workflow": workflow,
        "transaction": transaction,
        "replay": replay,
        "ownership": ownership,
        "fingerprint": policy_fingerprint(raw) if configured else None,
    }


def policy_fingerprint(policy: dict[str, Any]) -> str:
    material = json.dumps(policy, sort_keys=True, default=str)
    return hashlib.sha256(material.encode()).hexdigest()[:32]
