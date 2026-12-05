"""Interaction callback tokens must re-check the ISSUER's live account state.

An ``int.<id>.<secret>`` token in the callback URL is the sole credential on
the anonymous POST /applications/interactions/{token}/callback route. Its
resolver (``InteractionHandler.verify_interaction_token``) checked the token
family, SHA-256 hash, existence, expiry and the single-use flag, but never
re-read the issuer's LIVE account state. The admin status-toggle writes
``account_locked = 1`` and the deletion freeze writes ``deletion_status =
'frozen'`` straight into ``auth_users`` without touching ``app_interactions``.
A token minted while the issuer was active therefore kept letting a bot
respond for its whole TTL on every worker. These regressions pin that resolving
the credential re-runs the issuer-state gate and fails closed on a locked,
frozen or missing issuer, while a genuinely active issuer keeps the fast path.
"""

import time

import pytest

from src.core.applications.exceptions import InteractionNotFoundError
from src.core.applications.interactions.handler import InteractionHandler
from src.core.applications.oauth.tokens import generate_interaction_token

pytestmark = [pytest.mark.unit, pytest.mark.security]

_INTERACTION_ID = 9401001
_APP_ID = 9401002
_ISSUER = 9401003


class _IssuerDB:
    """DB stub: real token hash from the generator, configurable issuer row."""

    def __init__(self, issuer_row, token_hash):
        self._issuer_row = issuer_row
        self._token_hash = token_hash
        # Stamp the row per test, not at import time. xdist imports every
        # module during collection, and a long shard can execute this file
        # many minutes later; an import-time timestamp then makes the token
        # look expired and every assertion fails for the wrong reason.
        self._created_at_ms = int(time.time() * 1000)

    def fetch_one(self, sql, params=()):
        text = " ".join(str(sql).lower().split())
        if "from app_interactions" in text:
            return {
                "id": _INTERACTION_ID,
                "application_id": _APP_ID,
                "interaction_type": 2,
                "data": None,
                "server_id": None,
                "channel_id": None,
                "user_id": _ISSUER,
                "token_hash": self._token_hash,
                "version": 1,
                "message_id": None,
                "locale": None,
                "server_locale": None,
                "created_at": self._created_at_ms,
                "responded": 0,
                "response_payload_encrypted": None,
            }
        if "from auth_users" in text:
            return self._issuer_row
        return None


def _resolve(issuer_row):
    token, token_hash = generate_interaction_token(_INTERACTION_ID)
    handler = InteractionHandler(_IssuerDB(issuer_row, token_hash), {})
    return handler.verify_interaction_token(token)


def test_locked_issuer_denies_interaction_callback():
    with pytest.raises(InteractionNotFoundError):
        _resolve({"account_locked": 1, "deletion_status": "active"})


def test_frozen_issuer_denies_interaction_callback():
    with pytest.raises(InteractionNotFoundError):
        _resolve({"account_locked": 0, "deletion_status": "frozen"})


def test_missing_issuer_denies_interaction_callback():
    with pytest.raises(InteractionNotFoundError):
        _resolve(None)


def test_lookup_fault_denies_interaction_callback():
    token, token_hash = generate_interaction_token(_INTERACTION_ID)
    db = _IssuerDB(None, token_hash)
    original_fetch_one = db.fetch_one

    def boom(sql, params=()):
        if "from auth_users" in " ".join(str(sql).lower().split()):
            raise RuntimeError("auth_users lookup failed")
        return original_fetch_one(sql, params)

    db.fetch_one = boom
    handler = InteractionHandler(db, {})
    with pytest.raises(InteractionNotFoundError):
        handler.verify_interaction_token(token)


def test_active_issuer_still_resolves_interaction_callback():
    # Non-vacuity: the fail-closed gate must not deny a genuinely live issuer.
    interaction = _resolve({"account_locked": 0, "deletion_status": "active"})
    assert interaction.id == _INTERACTION_ID
    assert interaction.user_id == _ISSUER
