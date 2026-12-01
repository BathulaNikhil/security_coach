"""Phase 2 — probe registry and profiles."""

from security_coach.dynamic.profiles import probe_ids_for_profile, profile_description
from security_coach.dynamic.registry import (
    build_probe_registry,
    list_probes,
    validate_registry_against_catalog,
)
import pytest


def test_registry_has_68_deterministic_probes():
    reg = build_probe_registry(refresh=True)
    assert len(reg) == 71
    ids = list(reg.keys())
    assert ids == sorted(ids)
    for p in reg.values():
        assert p.category
        assert p.mapping_confidence in {"DIRECT", "PARTIAL", "INDIRECT", "UNSUPPORTED"}
        assert p.http_methods


def test_registry_catalog_refs_valid():
    assert validate_registry_against_catalog() == []


def test_profiles_nesting():
    quick = set(probe_ids_for_profile("quick") or [])
    standard = set(probe_ids_for_profile("standard") or [])
    assert quick <= standard
    assert probe_ids_for_profile("comprehensive") is None
    assert "transport.https" in quick
    assert "api.https_only" in standard
    assert "auth.login_success" not in standard  # comprehensive-only auth suite


def test_unknown_profile_raises():
    with pytest.raises(ValueError):
        probe_ids_for_profile("pentest")


def test_list_probes_filter():
    headers = list_probes(category="headers")
    assert headers
    assert all(p.category == "headers" for p in headers)
    assert profile_description("quick")
