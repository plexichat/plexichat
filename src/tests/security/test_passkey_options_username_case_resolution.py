"""Passkey option discovery must resolve usernames with the registration case rule.

Registration enforces exactly one account per ``LOWER(username)`` (unique index
plus pre-check), and both password-login paths look the principal up with
``LOWER(username) = LOWER(?)``.  Passkey authentication-options instead used
``username = ?`` -- a case-sensitive comparison -- so a caller spelling the
same principal in a different case took the unknown-user (dummy credential)
branch and could not discover the account's real passkeys.  The identifier
denotes one account in every other auth path; discovery must agree.

The test is non-vacuous: the exact-case spelling returns the real credential
both before and after the fix, while the case-folded spelling only resolves
once the lookup uses the registration case rule.
"""

from __future__ import annotations

import base64
import json
import os
import uuid
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import src.core.auth.passkeys as passkey_core
from src.utils import encryption

pytestmark = pytest.mark.security


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class _FakeDescriptor:
    def __init__(self, id: bytes):
        self.id = id


def _fake_generate_authentication_options(
    rp_id, challenge, allow_credentials=None, user_verification=None
):
    return SimpleNamespace(
        rp_id=rp_id,
        challenge=challenge,
        allow_credentials=list(allow_credentials or []),
    )


def _fake_options_to_json(options=None, **kwargs):
    opts = options if options is not None else kwargs.get("options")
    return json.dumps(
        {
            "rpId": opts.rp_id,
            "challenge": _b64u(opts.challenge),
            "allowCredentials": [
                {"type": "public-key", "id": _b64u(d.id)}
                for d in (opts.allow_credentials or [])
            ],
        }
    )


@pytest.fixture
def webauthn_stub(monkeypatch):
    monkeypatch.setattr(passkey_core, "WEBAUTHN_AVAILABLE", True)
    monkeypatch.setattr(passkey_core, "PublicKeyCredentialDescriptor", _FakeDescriptor)
    monkeypatch.setattr(
        passkey_core,
        "generate_authentication_options",
        _fake_generate_authentication_options,
    )
    monkeypatch.setattr(passkey_core, "options_to_json", _fake_options_to_json)
    monkeypatch.setattr(
        passkey_core,
        "UserVerificationRequirement",
        SimpleNamespace(PREFERRED="preferred"),
    )
    return passkey_core


def _allow_ids(result):
    return {c["id"] for c in result["options"]["allowCredentials"]}


def _register(db, auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(
            username=username,
            email=f"{username.lower()}@example.com",
            password="TestPass123!",
        )


def test_passkey_options_resolve_case_folded_username(
    db, auth_manager, webauthn_stub
):
    """A case variant of a registered principal must find its real passkeys."""
    username = f"PasskeyCase_{uuid.uuid4().hex[:10]}"
    user = _register(db, auth_manager, username)

    mgr = auth_manager._get_manager().passkeys
    mgr._ensure_tables()
    credential_id = _b64u(os.urandom(32))
    db.execute(
        "INSERT INTO auth_passkeys "
        "(user_id, credential_id, credential_public_key, sign_count, created_at) "
        "VALUES (?, ?, ?, 0, 0)",
        (user.id, credential_id, b"cose-key-placeholder"),
    )

    # Non-vacuity: the exact-case spelling already resolves the account.
    exact = auth_manager.generate_passkey_authentication_options(username=username)
    assert credential_id in _allow_ids(exact)

    # The regression: every case spelling of the one stored principal must
    # resolve to the same account, exactly like password login does.
    folded = auth_manager.generate_passkey_authentication_options(
        username=username.lower()
    )
    assert credential_id in _allow_ids(folded), (
        "case-folded spelling of the username took the unknown-user branch and "
        "returned only the dummy credential; passkey discovery disagrees with "
        "the case-insensitive registration/login rule"
    )
