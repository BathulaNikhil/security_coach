"""Bounded harmless injection scenarios — no exploit wordlists."""

from __future__ import annotations

import hashlib
import json
from typing import Any

# Deterministic, non-destructive probe values only.
HARMLESS_PAYLOADS: dict[str, list[str]] = {
    "sql_syntax": ["'", "''", "1'", "sc_probe"],
    "nosql_operator": [],  # body-shaped; see build helpers
    "path_traversal": ["sc_safe.txt", "sc_safe%2e%2e%2fnope"],
    "template_syntax": ["{{7}}", "${7}", "<%= 7 %>"],
    "command_meta": [";", "|", "`"],  # validation observation only — never executed by Coach
}


def scenario_fingerprint(scenario: dict[str, Any]) -> str:
    material = json.dumps(
        {
            "id": scenario.get("scenario_id"),
            "family": scenario.get("family"),
            "input_id": scenario.get("input_id"),
            "value": scenario.get("test_value"),
            "controls": scenario.get("control_ids"),
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(material.encode()).hexdigest()[:32]


def _base_scenario(
    *,
    scenario_id: str,
    family: str,
    target: dict[str, Any],
    test_value: Any,
    expected_safe: str,
    control_ids: list[str],
    prerequisites: list[str] | None = None,
) -> dict[str, Any]:
    row = {
        "scenario_id": scenario_id,
        "family": family,
        "input_id": target.get("input_id"),
        "method": target.get("method"),
        "path": target.get("path"),
        "location": target.get("location"),
        "name": target.get("name"),
        "test_value": test_value,
        "expected_safe_behavior": expected_safe,
        "control_ids": control_ids,
        "prerequisites": list(prerequisites or ["in_scope", "authorized_target"]),
        "risk_class": "indicator",
        "result": None,
    }
    row["fingerprint"] = scenario_fingerprint(row)
    return row


def build_injection_scenarios(inputs: list[dict[str, Any]], *, limit: int = 12) -> list[dict[str, Any]]:
    """Select a small deterministic scenario set from discovered inputs."""
    scenarios: list[dict[str, Any]] = []
    for inp in inputs:
        if len(scenarios) >= limit:
            break
        loc = inp.get("location")
        name = str(inp.get("name") or "").lower()
        # SQL-ish query/path/body string fields
        if loc in {"query", "path", "body"} and inp.get("data_type") in {None, "string", "integer"}:
            if any(k in name for k in ("id", "q", "query", "search", "filter", "name", "title")) or loc == "query":
                scenarios.append(
                    _base_scenario(
                        scenario_id=f"sql_syntax:{inp['input_id']}",
                        family="sql_indicator",
                        target=inp,
                        test_value="'",
                        expected_safe="validation_error_or_safe_empty_without_db_error_disclosure",
                        control_ids=["checklist.17", "wstg.WSTG-INJT-04"],
                    )
                )
        if loc == "body" and len(scenarios) < limit:
            scenarios.append(
                _base_scenario(
                    scenario_id=f"nosql_op:{inp['input_id']}",
                    family="nosql_indicator",
                    target=inp,
                    test_value={"$gt": ""},
                    expected_safe="reject_or_ignore_operator_property_without_authz_impact",
                    control_ids=["checklist.18"],
                    prerequisites=["json_body", "authorized_target"],
                )
            )
        if loc in {"path", "query"} and any(k in name for k in ("file", "path", "doc", "name", "filename")):
            scenarios.append(
                _base_scenario(
                    scenario_id=f"path_trav:{inp['input_id']}",
                    family="path_traversal",
                    target=inp,
                    test_value="sc_safe.txt",
                    expected_safe="containment_within_synthetic_fixture_root",
                    control_ids=["checklist.22"],
                    prerequisites=["synthetic_file_fixture"],
                )
            )
    # Always cap
    return scenarios[:limit]


def sql_error_signatures(text: str) -> list[str]:
    t = (text or "").lower()
    sigs = [
        "you have an error in your sql syntax",
        "sqlstate",
        "sqlite3.operationalerror",
        "psycopg2",
        "mysql_fetch",
        "ora-01756",
        "unclosed quotation mark after the character string",
        "sqlalchemy.exc",
        "odbc sql server driver",
        "pg::syntaxerror",
    ]
    return [s for s in sigs if s in t]
