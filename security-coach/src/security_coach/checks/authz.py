"""Phase C — dual-role access-control checks (explicit test identities)."""

from __future__ import annotations

from urllib.parse import urljoin

from ..auth_identities import ownership_evidence, sanitize_identity
from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import probe_url, scoped_request
from ._meta import map_for
from .base import CheckContext, CheckSpec, register
from .eval_policy import _body_fp, classify_access_response, redact_body_markers


def _enrich(finding: Finding) -> Finding:
    meta = map_for(finding.check_id)
    finding.checklist_ids = list(meta.get("checklist_ids") or finding.checklist_ids)
    finding.wstg_ids = list(meta.get("wstg_ids") or finding.wstg_ids)
    finding.remediation_id = finding.remediation_id or finding.check_id
    finding.execution_mode = ExecutionMode.AUTOMATED.value
    return finding


def _role_headers(role: dict) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    if role.get("token"):
        hdrs["Authorization"] = f"Bearer {role['token']}"
    if role.get("cookie"):
        hdrs["Cookie"] = str(role["cookie"]).split(";", 1)[0]
    return hdrs


def _abs(ctx: CheckContext, path_or_url: str) -> str:
    if path_or_url.startswith("http"):
        return path_or_url
    return urljoin(ctx.target_url + "/", path_or_url.lstrip("/"))


def _get(ctx: CheckContext, url: str, headers: dict[str, str]) -> dict:
    return scoped_request(url, method="GET", headers=headers, max_body_bytes=512, allow_methods=("GET",))


def _spa_baseline_fps(ctx: CheckContext) -> set[str]:
    """Build HTML body fingerprints from `/` (+ canary) for soft-404 comparison."""
    fps: set[str] = set()
    for path in ("/", "/__security_coach_spa_canary__"):
        probe = probe_url(ctx.target_url, path, max_body_bytes=512)
        markers = redact_body_markers(probe.get("body_snip") or "")
        fp = _body_fp(probe.get("body_snip"))
        if (
            probe.get("ok")
            and probe.get("status") == 200
            and markers.get("looks_html")
            and fp
        ):
            fps.add(fp)
    return fps


def _verdict_from_access(cls: str, *, fail_detail: str, pass_detail: str) -> tuple[Status, str, Severity]:
    if cls == "denied":
        return Status.PASS, pass_detail, Severity.INFO
    if cls == "granted":
        return Status.FAIL, fail_detail, Severity.HIGH
    if cls in ("spa_soft_404", "html_unconfirmed"):
        return (
            Status.MANUAL,
            f"HTML 200 classified as {cls} — status alone is not authorization evidence",
            Severity.MEDIUM,
        )
    return (
        Status.MANUAL,
        "Inconclusive HTTP status for authorization (404/other is not proof of denial)",
        Severity.INFO,
    )


@register
class AuthzUnauthProtectedCheck:
    check_id = "authz.unauth_protected"
    title = "Unauthenticated access to protected URL denied"
    spec = CheckSpec(
        check_id="authz.unauth_protected",
        title="Unauthenticated access denied",
        category="ATHZ",
        permissions=["allow_authenticated"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        from ..auth_identities import test_accounts_confirmed

        # Unauthenticated probe: needs auth testing enabled + confirm, not credentials.
        if not ctx.allow_authenticated:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Requires --allow-authenticated and --authz-protected-url",
                    evidence={"gate": "allow_authenticated"},
                    affected=ctx.target_url,
                )
            )
        if not test_accounts_confirmed(ctx.auth_config, ctx.roles):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Confirm authorized test environment (--confirm-test-accounts)",
                    evidence={"gate": "authorized_test_accounts"},
                    affected=ctx.target_url,
                )
            )
        path = ctx.auth_config.get("protected_url") or (ctx.roles.get("protected_url"))
        if not path:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Configure protected_url / --authz-protected-url",
                    affected=ctx.target_url,
                )
            )
        url = _abs(ctx, str(path))
        resp = _get(ctx, url, {})
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        status_code = int(resp.get("status") or 0)
        baseline = _spa_baseline_fps(ctx)
        classified = classify_access_response(
            status_code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=baseline,
        )
        st, detail, sev = _verdict_from_access(
            classified["class"],
            fail_detail="Protected URL returned accessible non-HTML/JSON 200 without credentials",
            pass_detail=f"Unauth request denied ({status_code})",
        )
        if st == Status.FAIL:
            sev = Severity.HIGH
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "status": status_code,
                    "access_class": classified["class"],
                    "fp": classified.get("fp"),
                    "spa_baseline_fps": sorted(baseline),
                },
                affected=url,
                remediation="Require authentication on protected routes server-side.",
                verification="GET protected URL without cookies/token → 401/403 (not SPA HTML 200).",
            )
        )


@register
class AuthzHorizontalIdorCheck:
    check_id = "authz.horizontal_idor"
    title = "Horizontal IDOR (Role A → Role B object)"
    spec = CheckSpec(
        check_id="authz.horizontal_idor",
        title="Horizontal IDOR",
        category="ATHZ",
        permissions=["allow_authenticated"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        role_a = ctx.roles.get("a") or {}
        role_b = ctx.roles.get("b") or {}
        template = ctx.auth_config.get("object_url_template") or ctx.roles.get("object_url_template")
        id_b = ctx.auth_config.get("object_id_b") or role_b.get("object_id")
        if not (role_a and template and id_b):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Need role A credentials, object_url_template, and object_id_b",
                    affected=ctx.target_url,
                )
            )
        url = _abs(ctx, str(template).replace("{id}", str(id_b)))
        resp = _get(ctx, url, _role_headers(role_a))
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        baseline = _spa_baseline_fps(ctx)
        classified = classify_access_response(
            code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=baseline,
        )
        markers = [
            m
            for m in (
                role_b.get("identity_id"),
                role_b.get("username"),
                role_b.get("object_id"),
                id_b,
                role_b.get("tenant_id"),
            )
            if m
        ]
        own = ownership_evidence(resp.get("body_snip"), expected_markers=[str(m) for m in markers])
        st, detail, sev = _verdict_from_access(
            classified["class"],
            fail_detail="Role A could read Role B object (possible IDOR)",
            pass_detail=f"Role A denied Role B object ({code})",
        )
        if classified["class"] == "granted" and own.get("confirmed_foreign_resource"):
            detail = "Role A retrieved Role B object with matching ownership markers"
            st, sev = Status.FAIL, Severity.CRITICAL
        elif classified["class"] == "granted" and not own.get("confirmed_foreign_resource"):
            # Still FAIL on granted non-HTML access, but note ownership ambiguity
            detail = (
                "Role A received granted access to Role B object URL "
                "(ownership markers not confirmed — treat as IDOR indicator)"
            )
            st, sev = Status.FAIL, Severity.CRITICAL
        if st == Status.FAIL:
            sev = Severity.CRITICAL
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "authz.horizontal_idor",
                    "status": code,
                    "access_class": classified["class"],
                    "template": template,
                    "fp": classified.get("fp"),
                    "identity_a": sanitize_identity(role_a, default_id="a"),
                    "identity_b": sanitize_identity(role_b, default_id="b"),
                    "ownership": own,
                    "expected_decision": "deny",
                    "actual_decision": classified["class"],
                    "limitation": "Single configured object — not full BOLA coverage; 403 alone ≠ complete authz",
                },
                affected=url,
                remediation="Enforce object-level authorization for every ID.",
                verification="Role A token must not read Role B's object ID (401/403, not soft-404 HTML).",
            )
        )


@register
class AuthzVerticalAdminCheck:
    check_id = "authz.vertical_admin"
    title = "Vertical privilege — low role to admin path"
    spec = CheckSpec(
        check_id="authz.vertical_admin",
        title="Vertical privilege check",
        category="ATHZ",
        permissions=["allow_authenticated"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        role_a = ctx.roles.get("a") or ctx.roles.get("low") or {}
        admin_url = ctx.auth_config.get("admin_url") or ctx.roles.get("admin_url")
        if not (role_a and admin_url):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Need low-priv role credentials and admin_url",
                    affected=ctx.target_url,
                )
            )
        url = _abs(ctx, str(admin_url))
        resp = _get(ctx, url, _role_headers(role_a))
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        baseline = _spa_baseline_fps(ctx)
        classified = classify_access_response(
            code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=baseline,
        )
        st, detail, sev = _verdict_from_access(
            classified["class"],
            fail_detail="Low-priv role accessed admin path (non-HTML/JSON 200)",
            pass_detail=f"Low-priv role denied admin path ({code})",
        )
        if st == Status.FAIL:
            sev = Severity.CRITICAL
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "authz.vertical_admin",
                    "status": code,
                    "access_class": classified["class"],
                    "fp": classified.get("fp"),
                    "spa_baseline_fps": sorted(baseline),
                    "identity": sanitize_identity(role_a, default_id="low"),
                    "expected_decision": "deny",
                    "actual_decision": classified["class"],
                    "limitation": "Single admin_url — not full privileged-function enumeration",
                },
                affected=url,
                remediation="Enforce role checks on admin routes server-side.",
                verification="Low-priv token must get 401/403 on admin_url (not SPA HTML 200/404).",
            )
        )


@register
class AuthzTenantIsolationCheck:
    check_id = "authz.tenant_isolation"
    title = "Cross-tenant object access denied"
    spec = CheckSpec(
        check_id="authz.tenant_isolation",
        title="Cross-tenant object access denied",
        category="ATHZ",
        permissions=["allow_authenticated"],
    )

    def run(self, ctx: CheckContext) -> Finding:
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        if blocked:
            return _enrich(blocked)
        role_a = ctx.roles.get("a") or {}
        role_b = ctx.roles.get("b") or {}
        template = (
            ctx.auth_config.get("tenant_object_url_template")
            or ctx.roles.get("tenant_object_url_template")
            or ctx.auth_config.get("object_url_template")
        )
        tenant_a = ctx.auth_config.get("tenant_id_a") or role_a.get("tenant_id")
        tenant_b = ctx.auth_config.get("tenant_id_b") or role_b.get("tenant_id")
        id_b = ctx.auth_config.get("object_id_b") or role_b.get("object_id")
        tenants_cfg = ctx.auth_config.get("tenants") if isinstance(ctx.auth_config.get("tenants"), dict) else {}
        if tenants_cfg and not tenant_a:
            keys = list(tenants_cfg.keys())
            if len(keys) >= 1:
                tenant_a = keys[0]
        if tenants_cfg and not tenant_b:
            keys = list(tenants_cfg.keys())
            if len(keys) >= 2:
                tenant_b = keys[1]
        if not (role_a and template and tenant_a and tenant_b and id_b):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail=(
                        "Need dual tenant identities, tenant_object_url_template "
                        "(with {tenant_id}/{id}), and object_id_b"
                    ),
                    evidence={
                        "scenario_id": "authz.tenant_isolation",
                        "missing": [
                            k
                            for k, ok in (
                                ("role_a", bool(role_a)),
                                ("template", bool(template)),
                                ("tenant_a", bool(tenant_a)),
                                ("tenant_b", bool(tenant_b)),
                                ("object_id_b", bool(id_b)),
                            )
                            if not ok
                        ],
                    },
                    affected=ctx.target_url,
                )
            )
        if str(tenant_a) == str(tenant_b):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="tenant_id_a and tenant_id_b must differ for isolation testing",
                    affected=ctx.target_url,
                )
            )
        url = _abs(
            ctx,
            str(template)
            .replace("{tenant_id}", str(tenant_b))
            .replace("{id}", str(id_b)),
        )
        resp = _get(ctx, url, _role_headers(role_a))
        if not resp.get("ok"):
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.ERROR,
                    severity=Severity.MEDIUM,
                    detail=str(resp.get("detail") or resp.get("error")),
                    affected=url,
                )
            )
        code = int(resp.get("status") or 0)
        baseline = _spa_baseline_fps(ctx)
        classified = classify_access_response(
            code,
            body_snip=resp.get("body_snip"),
            content_type=resp.get("content_type"),
            baseline_fps=baseline,
        )
        own = ownership_evidence(
            resp.get("body_snip"),
            expected_markers=[str(tenant_b), str(id_b), str(role_b.get("identity_id") or "")],
        )
        st, detail, sev = _verdict_from_access(
            classified["class"],
            fail_detail="Tenant A identity accessed Tenant B object (isolation failure)",
            pass_detail=f"Cross-tenant access denied ({code})",
        )
        if st == Status.FAIL:
            sev = Severity.CRITICAL
            if own.get("confirmed_foreign_resource"):
                detail = "Cross-tenant access returned foreign tenant/object markers"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=sev,
                detail=detail,
                evidence={
                    "scenario_id": "authz.tenant_isolation",
                    "status": code,
                    "access_class": classified["class"],
                    "tenant_a": str(tenant_a)[:80],
                    "tenant_b": str(tenant_b)[:80],
                    "identity_a": sanitize_identity(role_a, default_id="a"),
                    "identity_b": sanitize_identity(role_b, default_id="b"),
                    "ownership": own,
                    "expected_decision": "deny",
                    "actual_decision": classified["class"],
                    "limitation": "Configured synthetic tenants only — not proof of all tenant surfaces",
                },
                affected=url,
                remediation="Enforce tenant-scoped authorization on every object access path.",
                verification="Tenant A credentials must not read Tenant B synthetic objects.",
            )
        )
