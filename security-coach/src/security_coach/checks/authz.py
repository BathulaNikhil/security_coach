"""Phase C — dual-role access-control checks (explicit test identities)."""

from __future__ import annotations

from urllib.parse import urljoin

from ..models import ExecutionMode, Finding, Severity, Status
from ..probes.http import scoped_request
from ._meta import map_for
from .base import CheckContext, CheckSpec, register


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
    return scoped_request(url, method="GET", headers=headers, max_body_bytes=256, allow_methods=("GET",))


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
        # Needs configured protected URL; auth flag still required to enable module family
        blocked = ctx.auth_gate_blocked(self.check_id, self.title)
        # Allow this check with only protected_url + allow_authenticated even without passwords
        if not ctx.allow_authenticated:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Requires --allow-authenticated and --authz-protected-url",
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
        if status_code in (401, 403):
            st, detail = Status.PASS, f"Unauth request denied ({status_code})"
        elif status_code == 200:
            st, detail = Status.FAIL, "Protected URL returned 200 without credentials"
        else:
            st, detail = Status.NA, f"Unexpected status {status_code}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.HIGH if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={"status": status_code},
                affected=url,
                remediation="Require authentication on protected routes server-side.",
                verification="GET protected URL without cookies/token → 401/403.",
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
        if not ctx.allow_authenticated:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Requires --allow-authenticated and dual role credentials",
                    affected=ctx.target_url,
                )
            )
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
        if code in (401, 403, 404):
            st, detail = Status.PASS, f"Role A denied Role B object ({code})"
        elif code == 200:
            st, detail = Status.FAIL, "Role A could read Role B object (possible IDOR)"
        else:
            st, detail = Status.NA, f"Inconclusive status {code}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.CRITICAL if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={"status": code, "template": template},
                affected=url,
                remediation="Enforce object-level authorization for every ID.",
                verification="Role A token must not read Role B's object ID.",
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
        if not ctx.allow_authenticated:
            return _enrich(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    status=Status.BLOCKED,
                    severity=Severity.INFO,
                    detail="Requires --allow-authenticated, low-priv role, and admin_url",
                    affected=ctx.target_url,
                )
            )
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
        if code in (401, 403, 404):
            st, detail = Status.PASS, f"Low-priv role denied admin path ({code})"
        elif code == 200:
            st, detail = Status.FAIL, "Low-priv role accessed admin path"
        else:
            st, detail = Status.NA, f"Inconclusive status {code}"
        return _enrich(
            Finding(
                check_id=self.check_id,
                title=self.title,
                status=st,
                severity=Severity.CRITICAL if st == Status.FAIL else Severity.INFO,
                detail=detail,
                evidence={"status": code},
                affected=url,
                remediation="Enforce role checks on admin routes server-side.",
                verification="Low-priv token must not get 200 on admin_url.",
            )
        )
