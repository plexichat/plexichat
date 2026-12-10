"""A non-ASCII API access token must fail closed, not raise.

``_introspect_api_access_token`` resolves the token row via a blind index
that lowercases/strips the presented value (see
``BlindIndexMixin.blind_index_with_key``), then proved possession of the
exact secret with ``hmac.compare_digest(token, stored_token)`` on raw
strs. ``hmac.compare_digest`` raises ``TypeError`` on non-ASCII str
operands, so a normalized variant of a real token carrying a non-ASCII
character (e.g. NBSP U+00A0 padding, which ``strip()`` removes for the
index but the exact comparison kept) resolved to the row and then
escaped as a 500 instead of the fail-closed "not authentic" verdict.
The presented token reaches this code from the ``X-API-Access-Token``
header, whose values decode as latin-1.

The verifier is exercised with stubbed crypto/DB mirroring the real
lower+strip blind-index normalization; this keeps the test independent
of the shared migrated DB template while still driving the real
introspection path.
"""

from __future__ import annotations

import hashlib

import pytest

from src.core.auth.managers.api_token import ApiTokenMixin

pytestmark = [pytest.mark.unit, pytest.mark.auth]

_STORED = "test-token-0123456789abcdef"


def _index(value: str) -> str:
    return hashlib.sha256(value.lower().strip().encode("utf-8")).hexdigest()


class _Crypto:
    """Mirror the real blind-index normalization (lower + strip)."""

    def fast_blind_index(self, value, purpose):  # noqa: ARG002
        return _index(value)

    def legacy_fast_blind_index(self, value, purpose):  # noqa: ARG002
        return _index(value)

    def decrypt_data(self, ciphertext, context=None):  # noqa: ARG002
        return _STORED


class _DB:
    def fetch_one(self, query, params=()):  # noqa: ARG002
        if params and params[0] == _index(_STORED):
            return {
                "id": 7,
                "revoked": 0,
                "token_encrypted": "ciphertext",
                "expires_at": None,
                "scope_mode": "none",
                "last_used_at": 0,
                "first_used_at": None,
                "owner_account_locked": None,
                "owner_deletion_status": None,
            }
        return None


class _Verifier:
    _introspect_api_access_token = ApiTokenMixin._introspect_api_access_token
    _api_token_owner_active = staticmethod(
        ApiTokenMixin._api_token_owner_active
    )
    _normalize_access_token_scope_mode = (
        ApiTokenMixin._normalize_access_token_scope_mode
    )
    _match_api_access_token_scope = ApiTokenMixin._match_api_access_token_scope

    crypto = _Crypto()
    _db = _DB()

    def list_api_access_token_scopes(self, token_id):  # noqa: ARG002
        return []


def _authentic(token) -> bool:
    verdict = _Verifier()._introspect_api_access_token(token, "203.0.113.9")
    return verdict["authentic"]


def test_exact_token_authenticates():
    """Control: the stubbed row really resolves for the exact secret."""
    assert _authentic(_STORED) is True


def test_non_ascii_padded_variant_fails_closed():
    """NBSP padding resolves the blind index but must deny, not raise."""
    assert _authentic("\xa0" + _STORED + "\xa0") is False


def test_uppercase_variant_fails_closed():
    """Case-normalized collision still requires the exact secret."""
    assert _authentic(_STORED.upper()) is False


def test_non_ascii_token_fails_closed():
    """A wholly non-ASCII presented token denies cleanly."""
    assert _authentic("é" * 32) is False
