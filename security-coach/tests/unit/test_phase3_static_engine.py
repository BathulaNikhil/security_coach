"""Phase 3 — static rules, parsers, SCA, taint, redaction, profiles."""

from pathlib import Path

from security_coach.models import Status
from security_coach.static import run_repo_assessment
from security_coach.static.fingerprint import finding_fingerprint
from security_coach.static.parsers import parse_file
from security_coach.static.rules import list_rules, rule_ids_for_profile

VULN = Path(__file__).resolve().parents[1] / "fixtures" / "static_vuln"
SAFE = Path(__file__).resolve().parents[1] / "fixtures" / "static_safe"


def test_rule_registry_nonempty():
    rules = list_rules()
    assert len(rules) >= 15
    quick = set(rule_ids_for_profile("quick"))
    standard = set(rule_ids_for_profile("standard"))
    assert quick <= standard
    assert "static.secret.hardcoded" in quick


def test_python_parser_ast():
    text = (VULN / "sql_injection.py").read_text(encoding="utf-8")
    p = parse_file("sql_injection.py", text)
    assert p.ok
    assert p.language == "python"
    assert p.tree is not None


def test_js_parser_lite():
    text = (VULN / "xss.js").read_text(encoding="utf-8")
    p = parse_file("xss.js", text)
    assert p.ok
    assert p.language == "javascript"


def test_vuln_fixture_detects_sql_cmd_xss_secret_advisory():
    a = run_repo_assessment(str(VULN), mode="auto", profile="comprehensive")
    ids = {f.check_id for f in a.findings}
    assert "static.python.sql_injection" in ids
    assert "static.python.command_injection" in ids
    assert any("xss" in i or "eval" in i for i in ids)
    assert any("secret" in i for i in ids)
    assert "static.deps.advisory_match" in ids
    # secrets redacted
    for f in a.findings:
        blob = str(f.evidence) + f.detail
        assert "AKIAIOSFODNN7EXAMPLE" not in blob
        assert "sk_live_this_is_a_fake_test_key_12" not in blob


def test_safe_fixture_no_sql_injection_fail():
    a = run_repo_assessment(str(SAFE), mode="auto", profile="standard")
    sql_fails = [
        f
        for f in a.findings
        if f.check_id == "static.python.sql_injection" and f.status == Status.FAIL
    ]
    assert sql_fails == []
    cmd_fails = [
        f
        for f in a.findings
        if f.check_id == "static.python.command_injection" and f.status == Status.FAIL
    ]
    assert cmd_fails == []


def test_fingerprint_stable_across_line_shift():
    a = finding_fingerprint(rule_id="static.python.sql_injection", rel_path="a.py", snippet="SELECT")
    b = finding_fingerprint(rule_id="static.python.sql_injection", rel_path="a.py", snippet="SELECT")
    assert a == b
    assert a != finding_fingerprint(
        rule_id="static.python.sql_injection", rel_path="b.py", snippet="SELECT"
    )


def test_taint_heuristic_on_vuln_flow():
    a = run_repo_assessment(str(VULN), mode="auto", profile="comprehensive")
    taint = [f for f in a.findings if f.check_id == "static.taint.http_to_sink"]
    assert taint
    assert taint[0].evidence.get("confirmed") is False
    assert "limitation" in (taint[0].evidence or {})


def test_quick_profile_skips_java_taint_rules():
    a = run_repo_assessment(str(VULN), mode="auto", profile="quick")
    ids = {f.check_id for f in a.findings}
    assert "static.taint.http_to_sink" not in ids
    assert "static.java.sql_injection" not in ids
    assert (a.meta or {}).get("profile") == "quick"
    assert (a.meta or {}).get("static", {}).get("executes_code") is False


def test_never_claims_execute():
    a = run_repo_assessment(str(SAFE), mode="auto", profile="quick")
    assert a.meta["static"]["executes_code"] is False
    assert a.meta["static"]["installs_dependencies"] is False
