"""Tests for presence routes.

Covers the real endpoints:
- PUT /api/v1/users/@me/presence (update own status/custom status)
- GET /api/v1/users/{user_id}/presence (gated read)
"""

import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.utils import encryption


def _register_user(auth_manager):
    unique = uuid.uuid4().hex[:8]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=f"presroute_{unique}",
            email=f"presroute_{unique}@test.local",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(f"presroute_{unique}", "TestPass123!")
    return user, {"Authorization": f"Bearer {result.token}"}


def test_set_presence_updates_status(test_client, auth_manager):
    """PUT /users/@me/presence sets the persisted status and echoes it back."""
    user, headers = _register_user(auth_manager)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={"status": "dnd"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "dnd"
    assert body["user_id"] is not None

    follow_up = test_client.get(f"/api/v1/users/{user.id}/presence", headers=headers)
    assert follow_up.status_code == 200, follow_up.text
    assert follow_up.json()["status"] == "dnd"


def test_set_presence_with_custom_status(test_client, auth_manager):
    """A text custom status is persisted and returned."""
    user, headers = _register_user(auth_manager)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={"status": "online", "custom_status": "brb", "custom_emoji": "☕"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["custom_status"] == "brb"
    assert body["custom_emoji"] == "☕"

    follow_up = test_client.get(f"/api/v1/users/{user.id}/presence", headers=headers)
    assert follow_up.status_code == 200
    assert follow_up.json()["custom_status"] == "brb"
    assert follow_up.json()["custom_emoji"] == "☕"


def test_set_presence_emoji_only(test_client, auth_manager):
    """An emoji-only custom status (empty text) must survive the API path."""
    user, headers = _register_user(auth_manager)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={"status": "online", "custom_status": "", "custom_emoji": "🔥"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["custom_emoji"] == "🔥"

    follow_up = test_client.get(f"/api/v1/users/{user.id}/presence", headers=headers)
    assert follow_up.status_code == 200
    assert follow_up.json()["custom_emoji"] == "🔥"


def test_set_presence_invalid_status_rejected(test_client, auth_manager):
    """An unknown status value is a 400, not a silent accept or 500."""
    _, headers = _register_user(auth_manager)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={"status": "party"},
        headers=headers,
    )
    assert response.status_code == 400


def test_set_presence_without_auth(test_client):
    """Setting presence without authentication fails with 401."""
    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={"status": "online"},
    )
    assert response.status_code == 401


def test_get_presence_of_stranger_is_forbidden(
    test_client, auth_manager, second_test_user
):
    """Users without friendship/shared server cannot read others' presence."""
    _, headers = _register_user(auth_manager)
    stranger_id = second_test_user["user"].id

    response = test_client.get(f"/api/v1/users/{stranger_id}/presence", headers=headers)
    assert response.status_code == 404


def test_set_presence_with_expiry_preset_round_trips(test_client, auth_manager):
    """A preset expiry is resolved to epoch ms, persisted and echoed back."""
    user, headers = _register_user(auth_manager)
    before = int(time.time() * 1000)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={
            "status": "dnd",
            "custom_status": "Busy",
            "custom_status_expiry": "1h",
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["custom_status"] == "Busy"
    expires_at = body["custom_status_expires_at"]
    assert before + 60 * 60 * 1000 <= expires_at
    assert expires_at <= int(time.time() * 1000) + 60 * 60 * 1000

    follow_up = test_client.get(f"/api/v1/users/{user.id}/presence", headers=headers)
    assert follow_up.status_code == 200, follow_up.text
    assert follow_up.json()["custom_status"] == "Busy"
    assert follow_up.json()["custom_status_expires_at"] == expires_at


def test_set_presence_with_expiry_iso_instant(test_client, auth_manager):
    """An explicit ISO instant is accepted when it is future and <= 7 days."""
    _, headers = _register_user(auth_manager)
    target = datetime.now(timezone.utc) + timedelta(hours=2)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={
            "status": "online",
            "custom_status": "Heads down",
            "custom_status_expiry": target.isoformat(),
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text
    expected = int(target.timestamp() * 1000)
    assert abs(response.json()["custom_status_expires_at"] - expected) <= 2


@pytest.mark.parametrize(
    "expiry",
    [
        "1w",  # not in the closed preset set
        "2000-01-01T00:00:00Z",  # in the past
        "soon",
    ],
)
def test_set_presence_invalid_expiry_rejected(test_client, auth_manager, expiry):
    """A malformed, past or unknown expiry is a 400, not a silent accept."""
    _, headers = _register_user(auth_manager)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={
            "status": "online",
            "custom_status": "Busy",
            "custom_status_expiry": expiry,
        },
        headers=headers,
    )
    assert response.status_code == 400


def test_set_presence_expiry_beyond_seven_days_rejected(test_client, auth_manager):
    _, headers = _register_user(auth_manager)
    target = datetime.now(timezone.utc) + timedelta(days=8)

    response = test_client.put(
        "/api/v1/users/@me/presence",
        json={
            "status": "online",
            "custom_status": "Busy",
            "custom_status_expiry": target.isoformat(),
        },
        headers=headers,
    )
    assert response.status_code == 400


def test_presence_response_omits_expired_custom_status():
    """Read-time projection: an expired status never reaches a client."""
    from src.api.routes.presence import _presence_to_response

    now_ms = int(time.time() * 1000)
    expired = SimpleNamespace(
        status="online",
        last_seen=1,
        custom_status=SimpleNamespace(text="Busy", emoji=None, expires_at=now_ms - 1),
    )
    response = _presence_to_response(expired, 1)
    assert response.custom_status is None
    assert response.custom_emoji is None
    assert response.custom_status_expires_at is None

    future = SimpleNamespace(
        status="online",
        last_seen=1,
        custom_status=SimpleNamespace(
            text="Busy", emoji="💼", expires_at=now_ms + 60_000
        ),
    )
    kept = _presence_to_response(future, 1)
    assert kept.custom_status == "Busy"
    assert kept.custom_emoji == "💼"
    assert kept.custom_status_expires_at == now_ms + 60_000
