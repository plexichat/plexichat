"""Bounded work: an unchanged profile metadata PATCH must not rewrite or evict.

``ProfileManager.update_profile`` built its UPDATE from *supplied* fields, not
from fields that actually differed from the stored row. A client re-submitting
a settings form with the same values rewrote ``user_profiles``, bumped
``updated_at``, invalidated every viewer's cached profile projection and forced
a fresh resolve. The work below pins that path to a pure read.
"""

import pytest

from src.core.profiles.manager import ProfileManager
from src.tests._conftest.sql_guard import capture_executed_sql, update_statements

pytestmark = pytest.mark.unit

UID = 9_001_001


def _seed(db):
    db.execute(
        "INSERT INTO user_profiles "
        "(id, user_id, bio, banner_url, social_links, pronouns, location, timezone, "
        "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            9_001_001,
            UID,
            "same bio",
            "https://cdn.example.com/banner.png",
            '[{"platform": "github", "url": "https://github.com/example"}]',
            "they/them",
            "Mars",
            "UTC",
            1000,
            1000,
        ),
    )


def _no_invalidations(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "src.core.profiles.manager.invalidate_profile_read_cache",
        lambda user_id=None: calls.append(user_id),
    )
    return calls


def test_unchanged_profile_patch_skips_write_and_cache_invalidation(db, monkeypatch):
    _seed(db)
    mgr = ProfileManager(db)
    invalidations = _no_invalidations(monkeypatch)

    captured = capture_executed_sql(
        db,
        lambda: mgr.update_profile(
            UID,
            bio="same bio",
            banner_url="https://cdn.example.com/banner.png",
            social_links=[{"platform": "github", "url": "https://github.com/example"}],
            pronouns="they/them",
            location="Mars",
            timezone="UTC",
        ),
    )

    updates = update_statements(captured)
    assert updates == [], (
        f"unchanged profile PATCH issued {len(updates)} UPDATE(s): {updates}"
    )
    assert invalidations == [], (
        f"unchanged profile PATCH invalidated the read cache "
        f"{len(invalidations)} time(s): {invalidations}"
    )
    profile = mgr.get_profile(UID)
    assert profile["bio"] == "same bio"
    assert profile["updated_at"] == 1000


def test_changed_profile_patch_still_writes_and_invalidates(db, monkeypatch):
    _seed(db)
    mgr = ProfileManager(db)
    invalidations = _no_invalidations(monkeypatch)

    captured = capture_executed_sql(
        db, lambda: mgr.update_profile(UID, bio="new bio")
    )
    assert len(update_statements(captured)) == 1, "a real change must still persist"
    assert invalidations == [UID], "a real change must still evict cached profiles"
    assert mgr.get_profile(UID)["bio"] == "new bio"


def test_normalised_unchanged_values_are_a_no_op(db, monkeypatch):
    _seed(db)
    mgr = ProfileManager(db)
    invalidations = _no_invalidations(monkeypatch)

    captured = capture_executed_sql(
        db,
        lambda: mgr.update_profile(UID, bio="  same bio  ", pronouns=" they/them "),
    )
    assert update_statements(captured) == [], (
        "whitespace-only differences normalise to the stored value"
    )
    assert invalidations == []
