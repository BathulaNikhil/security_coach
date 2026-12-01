"""Phase 2 — dynamic assessment profiles."""

import pytest

from security_coach.dynamic.profiles import DYNAMIC_PROFILES, probe_ids_for_profile


def test_quick_profile_ids():
    ids = probe_ids_for_profile("quick")
    assert ids is not None
    assert ids == sorted(ids)
    assert "headers.csp" in ids
    assert "cookies.flags" in ids
    assert "api.https_only" not in ids


def test_standard_profile_ids():
    ids = probe_ids_for_profile("standard")
    assert ids is not None
    assert ids == sorted(ids)
    assert "headers.cors_wildcard" in ids
    assert "api.https_only" in ids


def test_comprehensive_means_all_probes():
    assert probe_ids_for_profile("comprehensive") is None


def test_unknown_profile_raises():
    with pytest.raises(ValueError, match="unknown dynamic profile"):
        probe_ids_for_profile("turbo")


def test_quick_is_subset_of_standard():
    quick = set(probe_ids_for_profile("quick") or [])
    standard = set(probe_ids_for_profile("standard") or [])
    assert quick <= standard
    assert quick < standard


def test_dynamic_profiles_tuple():
    assert DYNAMIC_PROFILES == ("quick", "standard", "comprehensive")
