"""Tests for user routes."""

from unittest.mock import patch

import src.api as api


def test_get_user_profile(test_client, test_user_with_token):
    """Test getting user profile."""
    token = test_user_with_token["token"]
    user_id = test_user_with_token["user"].id
    response = test_client.get(
        f"/api/v1/users/{user_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    # User routes might not be fully set up in tests
    assert response.status_code == 200


def test_update_user_profile(test_client, test_user_with_token):
    """Test updating user profile."""
    token = test_user_with_token["token"]
    # A username is the login identifier, so changing it requires a
    # current-password step-up. Supply the challenge and make verification
    # succeed; the gate itself is pinned in its own suite.
    with patch.object(api.get_auth(), "verify_user_password", return_value=True):
        response = test_client.patch(
            "/api/v1/users/@me",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "username": "newusername",
                "current_password": test_user_with_token["password"],
            },
        )
    # User routes might not be fully set up in tests
    assert response.status_code == 200


def test_user_routes_without_auth(test_client):
    """Test that user routes without authentication fail."""
    response = test_client.get("/api/v1/users/@me")
    assert response.status_code == 401
