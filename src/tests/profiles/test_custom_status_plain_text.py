"""Custom status text/emoji are plain text, never markup.

``custom_status_text`` and ``custom_status_emoji`` are persisted in
``user_profiles`` (mirrored to ``auth_users``) and in ``pres_custom_status``,
then re-emitted to every profile/presence viewer. Both storage boundaries
previously accepted any control-free string, so a status such as
``<img src=x onerror=alert(1)>`` was stored verbatim and handed to clients as
markup. The shared ``ui_text`` policy now owns the invariant on every path.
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


MARKUP_VALUES = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "hello <b>world</b>",
    '"><svg onload=alert(1)>',
]


@pytest.mark.parametrize("value", MARKUP_VALUES)
def test_status_text_validator_rejects_markup(value):
    from src.core.presence.validation import validate_status_text

    with pytest.raises(ValueError):
        validate_status_text(value)


@pytest.mark.parametrize(
    "value", ["<svg/onload=alert(1)>", "<script>alert(1)</script>"]
)
def test_emoji_validator_rejects_markup(value):
    from src.core.presence.validation import validate_emoji

    with pytest.raises(ValueError):
        validate_emoji(value)


def test_validators_still_accept_plain_text():
    from src.core.presence.validation import validate_emoji, validate_status_text

    assert validate_status_text("  working on it  ") == "working on it"
    assert validate_emoji(":tada:") == ":tada:"
    assert validate_emoji("🎯") == "🎯"


@pytest.mark.parametrize("value", MARKUP_VALUES)
def test_profile_manager_rejects_markup_status(profiles_setup, db, value):
    _seed(db, 903)
    profiles_setup.set_custom_status(903, text="safe status")

    with pytest.raises(ValueError):
        profiles_setup.set_custom_status(903, text=value)

    assert profiles_setup.get_profile(903)["custom_status_text"] == "safe status"


def test_profile_manager_rejects_markup_emoji(profiles_setup, db):
    _seed(db, 904)
    profiles_setup.set_custom_status(904, text="safe", emoji="✨")

    with pytest.raises(ValueError):
        profiles_setup.set_custom_status(904, emoji="<svg/onload=alert(1)>")

    assert profiles_setup.get_profile(904)["custom_status_emoji"] == "✨"
