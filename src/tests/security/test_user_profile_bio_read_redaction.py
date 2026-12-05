"""Regression: non-admin user-profile reads redact stored ``bio`` free text.

``GET /users/{user_id}/profile`` is a regular user-facing read (any
authenticated user, no admin gate). Every response path -- the default/empty
shape, the full projection, and the restricted projection -- funnels through
``_profile_payload``, which emitted the stored ``bio`` straight from the row
with no read-time scrubbing. Write-time validation only rejects control
characters in new rows, so a legacy row carrying a pasted credential reaches
the viewer verbatim. Pin read-time ``redact_secrets`` on that field so a
canary never leaks through any profile projection.
"""

from __future__ import annotations

import inspect

import pytest

from src.api.routes.features import profiles as profiles_routes

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-profile-bio"
_CANARY_BIO = f"Q3 triage api_key={_SECRET}"


def _profile(bio):
    return {"id": 7001, "user_id": 9001, "bio": bio, "created_at": 1000}


def test_user_profile_bio_read_redacts_stored_secret_at_read_time():
    assert _SECRET in _CANARY_BIO  # non-vacuity
    body = profiles_routes._profile_payload(_profile(_CANARY_BIO))
    bio = body["profile"]["bio"]
    assert "Q3 triage" in bio
    assert _SECRET not in bio, "stored credential leaked via profile bio read"
    assert "[REDACTED]" in bio


def test_user_profile_bio_read_keeps_benign_text():
    body = profiles_routes._profile_payload(_profile("Just a regular bio"))
    assert body["profile"]["bio"] == "Just a regular bio"


def test_user_profile_payload_routes_bio_through_redact_secrets():
    """Structural ratchet: future writers must keep the read-time scrub."""
    src = inspect.getsource(profiles_routes._profile_payload)
    assert "redact_secrets" in src
