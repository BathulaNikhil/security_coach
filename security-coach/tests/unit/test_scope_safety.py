import pytest

from security_coach.scope import ScopeError, assert_in_scope


def test_metadata_blocked():
    with pytest.raises(ScopeError):
        assert_in_scope("http://169.254.169.254/")


def test_localhost_allowed_by_default():
    d = assert_in_scope("http://127.0.0.1:9/")
    assert d.ok
    assert d.reason == "safety_checks_ok"
