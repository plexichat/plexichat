"""Profile timezone - IANA validation, clearing and the 400 contract.

The timezone is stored verbatim and rendered by clients (the local-time
display in the profile modal), so the manager only accepts names the system tz
database can resolve. An unknown zone raises ``ValueError``, which both
profile-update routes already map to 400; an empty string clears the field,
mirroring the other optional text fields. Fixed offsets and free-form labels
are not zone identifiers and are refused too.
"""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = pytest.mark.integration

PROFILE_UPDATE_URL = "/api/v1/features/users/@me/profile"
USER_UPDATE_URL = "/api/v1/users/@me"


@pytest.fixture
def profiles_setup(db):
    from src.core.profiles.manager import ProfileManager

    return ProfileManager(db)


def _seed(db, uid):
    db.execute(
        "INSERT INTO user_profiles (id, user_id, bio, social_links, created_at, updated_at) "
        f"VALUES ({uid}, {uid}, NULL, '[]', 1000, 1000)"
    )


def _register_and_login(auth_manager, label="tz_user"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return user, result.token


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Europe/London", "Europe/London"),
        ("America/New_York", "America/New_York"),
        ("Asia/Tokyo", "Asia/Tokyo"),
        ("UTC", "UTC"),
        ("  Europe/Berlin  ", "Europe/Berlin"),
    ],
)
def test_valid_iana_timezone_accepted(profiles_setup, db, value, expected):
    _seed(db, 951)
    out = profiles_setup.update_profile(951, timezone=value)
    assert out["timezone"] == expected
    assert profiles_setup.get_profile(951)["timezone"] == expected


@pytest.mark.parametrize(
    "value",
    [
        "Not/AZone",
        "Mars/Olympus_Mons",
        "GMT+2",
        "+02:00",
        "PST",
        "../../etc/passwd",
        "/etc/localtime",
        "Europe/London; DROP TABLE user_profiles",
        "<script>alert(1)</script>",
        "x" * 65,
    ],
)
def test_unknown_timezone_rejected_and_not_persisted(profiles_setup, db, value):
    _seed(db, 952)
    profiles_setup.update_profile(952, timezone="Europe/London")
    with pytest.raises(ValueError):
        profiles_setup.update_profile(952, timezone=value)
    assert profiles_setup.get_profile(952)["timezone"] == "Europe/London"


def test_empty_timezone_clears_and_none_leaves_unchanged(profiles_setup, db):
    _seed(db, 953)
    profiles_setup.update_profile(953, timezone="Europe/London")
    out = profiles_setup.update_profile(953)
    assert out["timezone"] == "Europe/London"
    out = profiles_setup.update_profile(953, timezone="")
    assert out["timezone"] is None
    assert profiles_setup.get_profile(953)["timezone"] is None


def test_whitespace_only_timezone_clears(profiles_setup, db):
    _seed(db, 954)
    profiles_setup.update_profile(954, timezone="Asia/Tokyo")
    out = profiles_setup.update_profile(954, timezone="   ")
    assert out["timezone"] is None


def test_default_profile_carries_unset_timezone(profiles_setup):
    assert profiles_setup.get_profile(955955)["timezone"] is None


def test_timezone_schemas_defer_validation_to_the_manager():
    # Both request models forward the value unchanged so the manager's
    # ValueError becomes the documented 400, not a 422 at the schema layer.
    from src.api.routes.features.profiles import ProfileUpdateRequest
    from src.api.schemas.users import UserUpdateRequest

    for model in (ProfileUpdateRequest, UserUpdateRequest):
        assert model(timezone="Europe/London").timezone == "Europe/London"
        assert model(timezone="").timezone == ""
        assert model(timezone="Not/AZone").timezone == "Not/AZone"
        assert model().timezone is None


@pytest.fixture
def user_token(auth_manager):
    return _register_and_login(auth_manager)


@pytest.mark.parametrize("url", [PROFILE_UPDATE_URL, USER_UPDATE_URL])
def test_unknown_timezone_returns_400(test_client, user_token, url):
    _, token = user_token
    resp = test_client.patch(
        url, headers=_headers(token), json={"timezone": "Not/AZone"}
    )
    assert resp.status_code == 400, resp.text


def _stored_timezone(db, user_id):
    row = db.fetch_one(
        "SELECT timezone FROM user_profiles WHERE user_id = ?", (user_id,)
    )
    return row["timezone"]


@pytest.mark.parametrize("url", [PROFILE_UPDATE_URL, USER_UPDATE_URL])
def test_valid_timezone_round_trips_and_empty_clears(
    test_client, user_token, db, url
):
    user, token = user_token

    resp = test_client.patch(
        url, headers=_headers(token), json={"timezone": "Europe/London"}
    )
    assert resp.status_code == 200, resp.text
    assert _stored_timezone(db, user.id) == "Europe/London"

    resp = test_client.patch(url, headers=_headers(token), json={"timezone": ""})
    assert resp.status_code == 200, resp.text
    assert _stored_timezone(db, user.id) is None
