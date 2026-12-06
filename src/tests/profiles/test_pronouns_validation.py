"""Pronouns validation — length cap plus conservative character allowlist.

Pronouns already persisted (``user_profiles.pronouns``), were accepted by both
profile-update routes, and followed the existing visibility projection. What
was missing: any character policy beyond the control-character ban, so a
value like ``<script>...`` was stored verbatim. The manager now refuses
anything outside letters plus a small punctuation set; ``HardeningViolation``
is a ``ValueError``, which both update routes already map to 400.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration


@pytest.fixture
def profiles_setup(db):
    from src.core.profiles.manager import ProfileManager

    return ProfileManager(db)


def _seed(db, uid):
    db.execute(
        "INSERT INTO user_profiles (id, user_id, bio, social_links, created_at, updated_at) "
        f"VALUES ({uid}, {uid}, NULL, '[]', 1000, 1000)"
    )


@pytest.mark.parametrize(
    "value,expected",
    [
        ("they/them", "they/them"),
        ("she/her", "she/her"),
        ("he/him", "he/him"),
        ("she/they", "she/they"),
        ("he/they", "he/they"),
        ("xe/xem", "xe/xem"),
        ("ey/em", "ey/em"),
        ("they", "they"),
        ("any pronouns", "any pronouns"),
        ("sie/ihr", "sie/ihr"),
        ("she/her (they/them)", "she/her (they/them)"),
        ("  they/them  ", "they/them"),
    ],
)
def test_valid_pronouns_accepted(profiles_setup, db, value, expected):
    _seed(db, 901)
    out = profiles_setup.update_profile(901, pronouns=value)
    assert out["pronouns"] == expected


@pytest.mark.parametrize(
    "value",
    [
        "<script>alert(1)</script>",
        "they/them<script>",
        'she/her"',
        "she\\her",
        "they/them😀",
        "they/them;DROP",
        "they@them",
        "they:them",
        "they\nthem",
        "123/456",
        "////",
        "x" * 41,
    ],
)
def test_invalid_pronouns_rejected_and_not_persisted(profiles_setup, db, value):
    _seed(db, 902)
    profiles_setup.update_profile(902, pronouns="they/them")
    with pytest.raises(ValueError):
        profiles_setup.update_profile(902, pronouns=value)
    assert profiles_setup.get_profile(902)["pronouns"] == "they/them"


def test_empty_pronouns_clears(profiles_setup, db):
    _seed(db, 903)
    profiles_setup.update_profile(903, pronouns="she/her")
    out = profiles_setup.update_profile(903, pronouns="")
    assert out["pronouns"] is None
