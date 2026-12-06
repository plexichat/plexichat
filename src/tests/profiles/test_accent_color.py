"""Per-user profile accent colour: strict ``#RRGGBB`` validation and clearing.

``user_profiles.accent_color`` is optional presentation metadata. The manager
accepts only a six-digit hex triplet (normalised to lowercase), stores an empty
string as NULL, and leaves the field untouched for ``None``. Both profile
update routes map the manager's ``ValueError`` to 400, and the profile GET
projection follows the same visibility precedent as the other display-only
fields (bio / banner): it is present in the full and limited projections and
absent from the minimal private one.
"""

from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

UID = 910_001


@pytest.fixture
def profiles_setup(db):
    from src.core.profiles.manager import ProfileManager

    return ProfileManager(db)


def _seed(db, uid=UID):
    db.execute(
        "INSERT INTO user_profiles (id, user_id, bio, social_links, created_at, updated_at) "
        "VALUES (?, ?, NULL, '[]', 1000, 1000)",
        (uid, uid),
    )


def test_fresh_schema_has_the_accent_column(db):
    assert db.column_exists("user_profiles", "accent_color") is True


def test_default_profile_has_no_accent(profiles_setup):
    assert profiles_setup.get_profile(999_999)["accent_color"] is None


@pytest.mark.parametrize("value", ["#a1b2c3", "#A1B2C3", "#000000", "#FFFFFF"])
def test_valid_hex_accepted_and_lowercased(profiles_setup, db, value):
    _seed(db)
    out = profiles_setup.update_profile(UID, accent_color=value)
    assert out["accent_color"] == value.lower()
    assert profiles_setup.get_profile(UID)["accent_color"] == value.lower()


@pytest.mark.parametrize(
    "value",
    [
        "red",
        "#fff",
        "#1234567",
        "#12345",
        "123456",
        "#GGGGGG",
        "#12345;",
        "rgb(1,2,3)",
        "url(https://evil.example/x)",
        "javascript:alert(1)",
        "<script>alert(1)</script>",
        "#123456 #123456",
    ],
)
def test_invalid_accent_rejected_and_prior_value_kept(profiles_setup, db, value):
    _seed(db)
    profiles_setup.update_profile(UID, accent_color="#112233")
    with pytest.raises(ValueError):
        profiles_setup.update_profile(UID, accent_color=value)
    assert profiles_setup.get_profile(UID)["accent_color"] == "#112233"


def test_empty_accent_clears(profiles_setup, db):
    _seed(db)
    profiles_setup.update_profile(UID, accent_color="#abcdef")
    out = profiles_setup.update_profile(UID, accent_color="")
    assert out["accent_color"] is None
    assert profiles_setup.get_profile(UID)["accent_color"] is None


def test_none_leaves_accent_unchanged(profiles_setup, db):
    _seed(db)
    profiles_setup.update_profile(UID, accent_color="#abcdef")
    out = profiles_setup.update_profile(UID, bio="hello", accent_color=None)
    assert out["accent_color"] == "#abcdef"


def test_bulk_profiles_carry_accent(profiles_setup, db):
    _seed(db)
    profiles_setup.update_profile(UID, accent_color="#00ff88")
    bulk = profiles_setup.get_bulk_profiles([UID])
    assert bulk[UID]["accent_color"] == "#00ff88"


def test_limited_projection_keeps_accent_but_private_does_not():
    from src.api.routes.features.profiles import (
        _LIMITED_PROFILE_FIELDS,
        _PRIVATE_PROFILE_FIELDS,
        _project_profile,
    )

    profile = {
        "user_id": 1,
        "bio": "hi",
        "banner_url": None,
        "accent_color": "#abcdef",
        "social_links": [],
        "pronouns": "they/them",
    }
    limited = _project_profile(profile, _LIMITED_PROFILE_FIELDS)
    assert limited["accent_color"] == "#abcdef"
    assert "pronouns" not in limited
    assert "accent_color" not in _PRIVATE_PROFILE_FIELDS


def _load_migration_module():
    path = (
        Path(__file__).resolve().parents[2]
        / "core"
        / "migrations"
        / "migrations"
        / "025_profile_accent_color.py"
    )
    spec = importlib.util.spec_from_file_location("migration_025", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_adds_column_idempotently_and_rolls_back():
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE user_profiles (id INTEGER PRIMARY KEY, user_id INTEGER)")
        migration = _load_migration_module()

        migration.up(conn)
        columns = [row[1] for row in conn.execute("PRAGMA table_info(user_profiles)")]
        assert "accent_color" in columns

        # A second apply must not raise (duplicate-column fallback).
        migration.up(conn)

        migration.down(conn)
        columns = [row[1] for row in conn.execute("PRAGMA table_info(user_profiles)")]
        assert "accent_color" not in columns
    finally:
        conn.close()
