"""Evaluate configured business-logic scenarios against live responses."""

from __future__ import annotations

from typing import Any


def evaluate_workflow_transition(
    *,
    policy: dict[str, Any],
    initial_state: str | None,
    attempted_transition: str | None,
    resulting_state: str | None,
    actor_role: str | None,
    http_status: int | None,
) -> dict[str, Any]:
    wf = policy.get("workflow") or {}
    if not wf:
        return {"status": "MANUAL", "detail": "No workflow policy configured", "family": "workflow"}
    allowed = wf.get("allowed_transitions") or []
    denied = wf.get("denied_transitions") or []
    # transitions as "from->to" or dicts
    def _norm(item: Any) -> str | None:
        if isinstance(item, str):
            return item
        if isinstance(item, dict) and item.get("from") is not None and item.get("to") is not None:
            return f"{item['from']}->{item['to']}"
        return None

    allowed_set = {x for x in (_norm(i) for i in allowed) if x}
    denied_set = {x for x in (_norm(i) for i in denied) if x}
    key = None
    if initial_state is not None and attempted_transition is not None:
        # attempted_transition may be full "a->b" or just target state
        if "->" in str(attempted_transition):
            key = str(attempted_transition)
        else:
            key = f"{initial_state}->{attempted_transition}"
    if key is None:
        return {"status": "BLOCKED", "detail": "Missing initial/attempted transition state", "family": "workflow"}

    required_role = (wf.get("transition_roles") or {}).get(key)
    if required_role and actor_role and actor_role != required_role:
        # unauthorized actor
        if http_status and int(http_status) in {401, 403}:
            return {
                "status": "PASS",
                "detail": f"Unauthorized role denied transition {key}",
                "family": "workflow",
                "transition": key,
            }
        if resulting_state and resulting_state == key.split("->", 1)[-1]:
            return {
                "status": "FAIL",
                "detail": f"Role {actor_role} completed restricted transition {key}",
                "family": "workflow",
                "transition": key,
            }
        return {
            "status": "MANUAL",
            "detail": f"Role mismatch for {key}; response inconclusive",
            "family": "workflow",
            "transition": key,
        }

    if key in denied_set:
        if resulting_state and resulting_state == key.split("->", 1)[-1]:
            return {
                "status": "FAIL",
                "detail": f"Denied transition {key} succeeded",
                "family": "workflow",
                "transition": key,
            }
        if http_status and int(http_status) in {400, 401, 403, 409, 422}:
            return {
                "status": "PASS",
                "detail": f"Denied transition {key} rejected ({http_status})",
                "family": "workflow",
                "transition": key,
            }
        return {
            "status": "MANUAL",
            "detail": f"Denied transition {key} inconclusive",
            "family": "workflow",
            "transition": key,
        }

    if key in allowed_set:
        if resulting_state and resulting_state == key.split("->", 1)[-1]:
            return {
                "status": "PASS",
                "detail": f"Allowed transition {key} observed",
                "family": "workflow",
                "transition": key,
            }
        return {
            "status": "MANUAL",
            "detail": f"Allowed transition {key} not confirmed by resulting state",
            "family": "workflow",
            "transition": key,
        }

    return {
        "status": "MANUAL",
        "detail": f"Transition {key} not listed in allowed/denied policy",
        "family": "workflow",
        "transition": key,
    }


def evaluate_transaction_integrity(
    *,
    policy: dict[str, Any],
    submitted: dict[str, Any],
    accepted: dict[str, Any] | None,
    http_status: int | None,
) -> dict[str, Any]:
    tx = policy.get("transaction") or {}
    if not tx:
        return {"status": "MANUAL", "detail": "No transaction policy configured", "family": "transaction"}
    rules = []
    qty = submitted.get("quantity")
    price = submitted.get("price")
    total = submitted.get("total")

    if tx.get("reject_negative_quantity") and isinstance(qty, (int, float)) and qty < 0:
        if http_status and int(http_status) in {400, 422}:
            return {"status": "PASS", "detail": "Negative quantity rejected", "family": "transaction"}
        if accepted and accepted.get("quantity") == qty:
            return {"status": "FAIL", "detail": "Negative quantity accepted", "family": "transaction"}
        return {"status": "MANUAL", "detail": "Negative quantity outcome inconclusive", "family": "transaction"}

    if tx.get("reject_client_price_override") and price is not None:
        server_price = (accepted or {}).get("price")
        expected = tx.get("server_price")
        if expected is not None and server_price is not None and float(server_price) == float(expected):
            if float(price) != float(expected):
                return {
                    "status": "PASS",
                    "detail": "Client price override ignored; server price enforced",
                    "family": "transaction",
                }
        if (
            expected is not None
            and server_price is not None
            and float(price) != float(expected)
            and float(server_price) == float(price)
        ):
            return {
                "status": "FAIL",
                "detail": "Client-supplied price persisted contrary to policy",
                "family": "transaction",
            }
        rules.append("price_check_inconclusive")

    if tx.get("reject_client_total_override") and total is not None and accepted:
        server_total = accepted.get("total")
        expected_total = accepted.get("quantity", 0)
        # Prefer explicit expected
        exp = tx.get("expected_total")
        if exp is not None and server_total is not None:
            if float(server_total) == float(exp) and float(total) != float(exp):
                return {
                    "status": "PASS",
                    "detail": "Client total override ignored",
                    "family": "transaction",
                }
            if float(server_total) == float(total) and float(total) != float(exp):
                return {
                    "status": "FAIL",
                    "detail": "Client total accepted contrary to policy",
                    "family": "transaction",
                }
        _ = expected_total

    if rules:
        return {"status": "MANUAL", "detail": ";".join(rules), "family": "transaction"}
    return {
        "status": "MANUAL",
        "detail": "Transaction fields present but no decisive policy match",
        "family": "transaction",
    }


def evaluate_replay(
    *,
    policy: dict[str, Any],
    first_status: int | None,
    second_status: int | None,
    first_resource_id: str | None,
    second_resource_id: str | None,
    idempotency_key_used: bool,
) -> dict[str, Any]:
    rp = policy.get("replay") or {}
    if not rp:
        return {"status": "MANUAL", "detail": "No replay/idempotency policy configured", "family": "replay"}
    expect = str(rp.get("expected") or "idempotent_same_resource")
    if expect == "idempotent_same_resource":
        if not idempotency_key_used:
            return {
                "status": "BLOCKED",
                "detail": "Idempotency key required by policy but not used",
                "family": "replay",
            }
        if first_resource_id and second_resource_id and first_resource_id == second_resource_id:
            return {
                "status": "PASS",
                "detail": "Duplicate submit returned same synthetic resource",
                "family": "replay",
            }
        if first_resource_id and second_resource_id and first_resource_id != second_resource_id:
            return {
                "status": "FAIL",
                "detail": "Duplicate submit created distinct resources under idempotency key",
                "family": "replay",
            }
        if second_status and int(second_status) in {409, 422}:
            return {
                "status": "PASS",
                "detail": "Duplicate submit rejected",
                "family": "replay",
            }
        return {
            "status": "MANUAL",
            "detail": f"Replay statuses {first_status}/{second_status} inconclusive",
            "family": "replay",
        }
    if expect == "duplicate_rejected":
        if second_status and int(second_status) in {409, 422, 400}:
            return {"status": "PASS", "detail": "Duplicate rejected per policy", "family": "replay"}
        if second_status and 200 <= int(second_status) < 300:
            return {
                "status": "FAIL",
                "detail": "Duplicate accepted when policy requires rejection",
                "family": "replay",
            }
    return {"status": "MANUAL", "detail": f"Unhandled replay expectation {expect}", "family": "replay"}


def evaluate_multistep_ownership(
    *,
    policy: dict[str, Any],
    creator_role: str | None,
    modifier_role: str | None,
    same_owner: bool | None,
    modify_status: int | None,
    resource_owner_ref: str | None,
    modifier_owner_ref: str | None,
) -> dict[str, Any]:
    own = policy.get("ownership") or {}
    if not own:
        return {"status": "MANUAL", "detail": "No ownership workflow policy configured", "family": "ownership"}
    expect_deny_cross = bool(own.get("deny_cross_owner_modify", True))
    if same_owner is False or (
        resource_owner_ref and modifier_owner_ref and resource_owner_ref != modifier_owner_ref
    ):
        if expect_deny_cross:
            if modify_status and int(modify_status) in {401, 403, 404}:
                return {
                    "status": "PASS",
                    "detail": "Cross-owner modify denied",
                    "family": "ownership",
                    "creator_role": creator_role,
                    "modifier_role": modifier_role,
                }
            if modify_status and 200 <= int(modify_status) < 300:
                return {
                    "status": "FAIL",
                    "detail": "Cross-owner modify succeeded",
                    "family": "ownership",
                    "creator_role": creator_role,
                    "modifier_role": modifier_role,
                }
            return {
                "status": "MANUAL",
                "detail": f"Cross-owner modify status {modify_status} inconclusive",
                "family": "ownership",
            }
    sod = own.get("separation_of_duties")
    if sod and creator_role and modifier_role and creator_role == modifier_role:
        # self-approval attempt
        if modify_status and int(modify_status) in {401, 403}:
            return {
                "status": "PASS",
                "detail": "Separation of duties enforced",
                "family": "ownership",
            }
        if modify_status and 200 <= int(modify_status) < 300:
            return {
                "status": "FAIL",
                "detail": "Self-approval / SoD violation",
                "family": "ownership",
            }
    return {
        "status": "MANUAL",
        "detail": "Ownership scenario lacked decisive evidence",
        "family": "ownership",
    }
