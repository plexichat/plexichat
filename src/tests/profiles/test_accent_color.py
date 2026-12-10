"""Profile accent color — strict ``#RRGGBB`` validation and clearing.

The accent color is painted into a scoped inline style by viewers' clients,
so the manager accepts exactly ``#RRGGBB`` hex and nothing else (no named
colors, no ``#RGB`` shorthand, no CSS syntax). A refusal raises
``HardeningViolation`` (a ``ValueError``), which both profile-update routes
already map to 400; an empty string clears the field, mirroring pronouns.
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
        ("#112233", "#112233"),
        ("#A1b2C3", "#A1b2C3"),
        ("#abcdef", "#abcdef"),
        ("  #FF8800  ", "#FF8800"),
    ],
)
def test_valid_accent_color_accepted(profiles_setup, db, value, expected):
    _seed(db, 941)
    out = profiles_setup.update_profile(941, accent_color=value)
    assert out["accent_color"] == expected
    assert profiles_setup.get_profile(941)["accent_color"] == expected


@pytest.mark.parametrize(
    "value",
    [
        "red",
        "#123",
        "#12345",
        "#1234567",
        "123456",
        "#GGGGGG",
        "#112233; background: url(x)",
        "expression(alert(1))",
        "#112233!important",
        "url(javascript:alert(1))",
        "#11223\n",
        "x" * 8,
    ],
)
def test_invalid_accent_color_rejected_and_not_persisted(profiles_setup, db, value):
    _seed(db, 942)
    profiles_setup.update_profile(942, accent_color="#112233")
    with pytest.raises(ValueError):
        profiles_setup.update_profile(942, accent_color=value)
    assert profiles_setup.get_profile(942)["accent_color"] == "#112233"


def test_empty_accent_color_clears_and_none_leaves_unchanged(profiles_setup, db):
    _seed(db, 943)
    profiles_setup.update_profile(943, accent_color="#445566")
    out = profiles_setup.update_profile(943)
    assert out["accent_color"] == "#445566"
    out = profiles_setup.update_profile(943, accent_color="")
    assert out["accent_color"] is None
    assert profiles_setup.get_profile(943)["accent_color"] is None


def test_default_profile_carries_unset_accent_color(profiles_setup):
    out = profiles_setup.get_profile(944944)
    assert out["accent_color"] is None


def test_accent_color_routes_accept_only_hex_shape():
    # Both request schemas pass a bad shape through to the manager (which
    # answers 400) instead of rejecting it as a 422 at the schema layer, and
    # both forward a valid value / a clear to the manager unchanged.
    from src.api.routes.features.profiles import ProfileUpdateRequest
    from src.api.schemas.users import UserUpdateRequest

    for model in (ProfileUpdateRequest, UserUpdateRequest):
        assert model(accent_color="#A1B2C3").accent_color == "#A1B2C3"
        assert model(accent_color="").accent_color == ""
        assert model(accent_color="not-a-color").accent_color == "not-a-color"
        assert model().accent_color is None
