"""Phase 16 — configured business-logic probes (synthetic / gated writes)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin

from ..business_logic.engine import (
    evaluate_multistep_ownership,
    evaluate_replay,
    evaluate_transaction_integrity,
    evaluate_workflow_transition,
)
from ..business_logic.policy import load_business_policy
from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import scoped_request
from ..scope import assert_in_scope
from ._meta import map_for
from .base import CheckContext, CheckSpec, register


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj).encode("utf-8")



def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    finding.execution_mode = ExecutionMode.AUTOMATED.value
    return finding


def _root(ctx: CheckContext) -> str:
    return str(ctx.api_base or ctx.auth_config.get("api_base") or ctx.target_url).rstrip("/")


def _join(base: str, path: str) -> str:
    if path.startswith("http"):
        return path
    return urljoin(base + "/", path.lstrip("/"))


def _headers_for_role(ctx: CheckContext, role_key: str) -> dict[str, str]:
    role = (ctx.roles or {}).get(role_key) or {}
    hdrs: dict[str, str] = {}
    if role.get("token"):
        hdrs["Authorization"] = f"Bearer {role['token']}"
    elif ctx.credentials.get("token") and role_key in {"owner", "a"}:
        hdrs["Authorization"] = f"Bearer {ctx.credentials['token']}"
    if role.get("api_key"):
        hdrs["X-API-Key"] = str(role["api_key"])
    return hdrs


def _write_gate(ctx: CheckContext, check_id: str, title: str, policy: dict[str, Any]) -> Finding | None:
    api_blocked = ctx.api_gate_blocked(check_id, title)
    if api_blocked:
        return _enrich(api_blocked)
    if not policy.get("configured"):
        return _enrich(
            Finding(
                check_id=check_id,
                title=title,
                status=Status.MANUAL,
                severity=Severity.INFO,
                detail="business_logic policy not configured — cannot confirm expected behavior",
                evidence={"gate": "missing_busl_policy"},
                affected=ctx.target_url,
            )
        )
    return None


def _require_write(ctx: CheckContext, check_id: str, title: str, policy: dict[str, Any]) -> Finding | None:
    if not (ctx.allow_api_write_tests and policy.get("test_environment") and policy.get("allow_writes")):
        return _enrich(
            Finding(
                check_id=check_id,
                title=title,
                status=Status.BLOCKED,
                severity=Severity.INFO,
                detail="Write/business mutation requires --allow-api-write-tests + test_environment + policy.allow_writes",
                evidence={"gate": "write_authorization"},
                affected=ctx.target_url,
            )
        )
    auth_blocked = ctx.auth_gate_blocked(check_id, title)
    if auth_blocked:
        return _enrich(auth_blocked)
    return None


def _json_body(resp: dict[str, Any]) -> dict[str, Any]:
    raw = resp.get("body_snip") or resp.get("text") or ""
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


@register
class BuslWorkflowTransitionCheck:
    check_id = "busl.workflow_transition"
    title = "Business workflow transition"
    spec = CheckSpec(
        check_id="busl.workflow_transition",
        title="Business workflow transition",
        category="business_logic",
        safe_policy="Configured synthetic transitions only",
    )

    def run(self, ctx: CheckContext) -> Finding:
        policy = load_business_policy(ctx.auth_config)
        early = _write_gate(ctx, self.check_id, self.title, policy)
        if early and early.status in {Status.MANUAL, Status.BLOCKED}:
            # MANUAL for missing policy is intentional; still need api gate
            if not policy.get("configured"):
                api = ctx.api_gate_blocked(self.check_id, self.title)
                return _enrich(api) if api else early
            return early
        write_block = _require_write(ctx, self.check_id, self.title, policy)
        if write_block:
            return write_block
        wf = policy.get("workflow") or {}
        path = wf.get("path")
        if not path:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="workflow.path missing in business_logic policy",
                    evidence={"gate": "missing_workflow_path"},
                    affected=ctx.target_url,
                )
            )
        body = wf.get("body") or {}
        role_key = str(wf.get("actor_role") or "a")
        url = _join(_root(ctx), str(path))
        try:
            assert_in_scope(url)
            resp = scoped_request(
                url,
                method=str(wf.get("method") or "POST"),
                headers={**_headers_for_role(ctx, role_key), "Content-Type": "application/json"},
                body=_json_bytes(body),
                max_body_bytes=4096,
            )
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(exc)[:200],
                    affected=url,
                )
            )
        data = _json_body(resp)
        verdict = evaluate_workflow_transition(
            policy=policy,
            initial_state=wf.get("initial_state") or data.get("previous_state"),
            attempted_transition=wf.get("attempted") or body.get("transition") or body.get("state"),
            resulting_state=data.get("state") or data.get("status"),
            actor_role=role_key,
            http_status=resp.get("status"),
        )
        st = Status[verdict["status"]]
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=verdict.get("detail") or "",
                evidence={
                    "family": "workflow",
                    "policy_fingerprint": policy.get("fingerprint"),
                    "http_status": resp.get("status"),
                    "transition": verdict.get("transition"),
                    "resulting_state": data.get("state") or data.get("status"),
                    "confidence": "MEDIUM" if st in {Status.PASS, Status.FAIL} else "LOW",
                    "limitation": "Requires explicit allowed/denied transitions — no inferred business rules",
                },
                affected=url,
            )
        )


@register
class BuslTransactionIntegrityCheck:
    check_id = "busl.transaction_integrity"
    title = "Transaction integrity (synthetic)"
    spec = CheckSpec(
        check_id="busl.transaction_integrity",
        title="Transaction integrity (synthetic)",
        category="business_logic",
        safe_policy="Synthetic cart/order fixtures — no real payments",
    )

    def run(self, ctx: CheckContext) -> Finding:
        policy = load_business_policy(ctx.auth_config)
        if not policy.get("configured") or not (policy.get("transaction") or {}):
            api = ctx.api_gate_blocked(self.check_id, self.title)
            if api:
                return _enrich(api)
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.MANUAL,
                    severity=Severity.INFO,
                    detail="No transaction policy configured",
                    evidence={"gate": "missing_transaction_policy"},
                    affected=ctx.target_url,
                )
            )
        write_block = _require_write(ctx, self.check_id, self.title, policy)
        if write_block:
            return write_block
        tx = policy.get("transaction") or {}
        path = tx.get("path")
        if not path:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="transaction.path missing",
                    evidence={"gate": "missing_tx_path"},
                    affected=ctx.target_url,
                )
            )
        submitted = dict(tx.get("submit") or {"quantity": -1, "price": 1, "total": 1})
        url = _join(_root(ctx), str(path))
        try:
            assert_in_scope(url)
            resp = scoped_request(
                url,
                method=str(tx.get("method") or "POST"),
                headers={**_headers_for_role(ctx, str(tx.get("actor_role") or "owner")), "Content-Type": "application/json"},
                body=_json_bytes(submitted),
                max_body_bytes=4096,
            )
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(exc)[:200],
                    affected=url,
                )
            )
        accepted = _json_body(resp)
        verdict = evaluate_transaction_integrity(
            policy=policy,
            submitted=submitted,
            accepted=accepted,
            http_status=resp.get("status"),
        )
        st = Status[verdict["status"]]
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=verdict.get("detail") or "",
                evidence={
                    "family": "transaction",
                    "http_status": resp.get("status"),
                    "submitted_keys": sorted(submitted.keys()),
                    "accepted_keys": sorted(accepted.keys()),
                    "policy_fingerprint": policy.get("fingerprint"),
                    "confidence": "MEDIUM" if st in {Status.PASS, Status.FAIL} else "LOW",
                    "limitation": "No real monetary transactions",
                },
                affected=url,
            )
        )


@register
class BuslReplayIdempotencyCheck:
    check_id = "busl.replay_idempotency"
    title = "Replay / idempotency (synthetic)"
    spec = CheckSpec(
        check_id="busl.replay_idempotency",
        title="Replay / idempotency (synthetic)",
        category="business_logic",
        safe_policy="At most two bounded synthetic submits",
    )

    def run(self, ctx: CheckContext) -> Finding:
        policy = load_business_policy(ctx.auth_config)
        if not policy.get("configured") or not (policy.get("replay") or {}):
            api = ctx.api_gate_blocked(self.check_id, self.title)
            if api:
                return _enrich(api)
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.MANUAL,
                    severity=Severity.INFO,
                    detail="No replay policy configured",
                    evidence={"gate": "missing_replay_policy"},
                    affected=ctx.target_url,
                )
            )
        write_block = _require_write(ctx, self.check_id, self.title, policy)
        if write_block:
            return write_block
        rp = policy.get("replay") or {}
        path = rp.get("path")
        if not path:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="replay.path missing",
                    affected=ctx.target_url,
                )
            )
        key = str(rp.get("idempotency_key") or "sc-idem-1")
        body = rp.get("body") or {"title": "sc-replay"}
        url = _join(_root(ctx), str(path))
        hdr_base = {
            **_headers_for_role(ctx, str(rp.get("actor_role") or "owner")),
            "Content-Type": "application/json",
            "Idempotency-Key": key,
        }
        try:
            assert_in_scope(url)
            r1 = scoped_request(url, method="POST", headers=hdr_base, body=_json_bytes(body), max_body_bytes=4096)
            r2 = scoped_request(url, method="POST", headers=hdr_base, body=_json_bytes(body), max_body_bytes=4096)
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(exc)[:200],
                    affected=url,
                )
            )
        d1, d2 = _json_body(r1), _json_body(r2)
        verdict = evaluate_replay(
            policy=policy,
            first_status=r1.get("status"),
            second_status=r2.get("status"),
            first_resource_id=str(d1.get("id")) if d1.get("id") is not None else None,
            second_resource_id=str(d2.get("id")) if d2.get("id") is not None else None,
            idempotency_key_used=True,
        )
        st = Status[verdict["status"]]
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=verdict.get("detail") or "",
                evidence={
                    "family": "replay",
                    "first_status": r1.get("status"),
                    "second_status": r2.get("status"),
                    "same_resource": d1.get("id") == d2.get("id"),
                    "policy_fingerprint": policy.get("fingerprint"),
                    "confidence": "MEDIUM" if st in {Status.PASS, Status.FAIL} else "LOW",
                    "limitation": "Exactly two requests; missing idempotency ≠ automatic vulnerability without policy",
                },
                affected=url,
            )
        )


@register
class BuslMultistepOwnershipCheck:
    check_id = "busl.multistep_ownership"
    title = "Multi-step ownership boundary"
    spec = CheckSpec(
        check_id="busl.multistep_ownership",
        title="Multi-step ownership boundary",
        category="business_logic",
        safe_policy="Synthetic resource create+modify with role A/B",
    )

    def run(self, ctx: CheckContext) -> Finding:
        policy = load_business_policy(ctx.auth_config)
        if not policy.get("configured") or not (policy.get("ownership") or {}):
            api = ctx.api_gate_blocked(self.check_id, self.title)
            if api:
                return _enrich(api)
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.MANUAL,
                    severity=Severity.INFO,
                    detail="No ownership policy configured",
                    evidence={"gate": "missing_ownership_policy"},
                    affected=ctx.target_url,
                )
            )
        write_block = _require_write(ctx, self.check_id, self.title, policy)
        if write_block:
            return write_block
        own = policy.get("ownership") or {}
        create_path = own.get("create_path")
        modify_path_tmpl = own.get("modify_path")  # may include {id}
        if not create_path or not modify_path_tmpl:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="ownership.create_path and modify_path required",
                    affected=ctx.target_url,
                )
            )
        creator = str(own.get("creator_role") or "owner")
        modifier = str(own.get("modifier_role") or "b")
        create_url = _join(_root(ctx), str(create_path))
        try:
            assert_in_scope(create_url)
            created = scoped_request(
                create_url,
                method="POST",
                headers={**_headers_for_role(ctx, creator), "Content-Type": "application/json"},
                body=_json_bytes(own.get("create_body") or {"title": "sc-own"}),
                max_body_bytes=4096,
            )
            data = _json_body(created)
            rid = str(data.get("id") or own.get("resource_id") or "")
            if not rid:
                return _enrich(
                    Finding(
                        check_id=self.check_id,
                        title=self.title,
                        status=Status.BLOCKED,
                        severity=Severity.INFO,
                        detail="Create did not return synthetic resource id",
                        evidence={"create_status": created.get("status")},
                        affected=create_url,
                    )
                )
            mod_path = str(modify_path_tmpl).replace("{id}", rid)
            mod_url = _join(_root(ctx), mod_path)
            assert_in_scope(mod_url)
            modified = scoped_request(
                mod_url,
                method=str(own.get("modify_method") or "POST"),
                headers={**_headers_for_role(ctx, modifier), "Content-Type": "application/json"},
                body=_json_bytes(own.get("modify_body") or {"title": "hijack"}),
                max_body_bytes=4096,
            )
        except Exception as exc:  # noqa: BLE001
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(exc)[:200],
                    affected=create_url,
                )
            )
        creator_owner = ((ctx.roles or {}).get(creator) or {}).get("owner_id") or creator
        modifier_owner = ((ctx.roles or {}).get(modifier) or {}).get("owner_id") or modifier
        verdict = evaluate_multistep_ownership(
            policy=policy,
            creator_role=creator,
            modifier_role=modifier,
            same_owner=creator_owner == modifier_owner,
            modify_status=modified.get("status"),
            resource_owner_ref=str(creator_owner),
            modifier_owner_ref=str(modifier_owner),
        )
        st = Status[verdict["status"]]
        # cleanup if configured
        cleanup = own.get("cleanup_path")
        cleanup_status = None
        if cleanup:
            try:
                c_url = _join(_root(ctx), str(cleanup).replace("{id}", rid))
                c_resp = scoped_request(
                    c_url,
                    method=str(own.get("cleanup_method") or "POST"),
                    headers={**_headers_for_role(ctx, creator), "Content-Type": "application/json"},
                    body=_json_bytes(own.get("cleanup_body") or {}),
                    max_body_bytes=1024,
                )
                cleanup_status = c_resp.get("status")
            except Exception:  # noqa: BLE001
                cleanup_status = "error"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.CRITICAL if st == Status.FAIL else Severity.INFO,
                detail=verdict.get("detail") or "",
                evidence={
                    "family": "ownership",
                    "create_status": created.get("status"),
                    "modify_status": modified.get("status"),
                    "cleanup_status": cleanup_status,
                    "creator_role": creator,
                    "modifier_role": modifier,
                    "resource_ref": "synthetic",
                    "policy_fingerprint": policy.get("fingerprint"),
                    "confidence": "HIGH" if st in {Status.PASS, Status.FAIL} else "LOW",
                    "limitation": "Synthetic resources only; HTTP success alone is not bypass proof without ownership refs",
                },
                affected=create_url,
            )
        )
