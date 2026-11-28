"""SEC-215: a bool rowcount must not authorize a lost passkey-challenge claim.

``bool`` subclasses ``int``.  The single-winner claim in
``PasskeyManager.verify_authentication`` is::

    UPDATE auth_passkey_challenges SET used = 1 WHERE id = ? AND used = 0

The deny guard ``not isinstance(rowcount, int) or rowcount < 1`` evaluates to
False for ``True`` (``isinstance(True, int)`` is True and ``True < 1`` is
False), so a DB wrapper that surfaces boolean success instead of the affected
row count lets a request that LOST the claim proceed: two concurrent
verifications of one captured challenge could both mint a session.

Only a genuine non-bool integer >= 1 is proof of a won claim.  The DB double
raises on every write except the guarded claim, so no fallback claimant can
win and mask a fail-open.
"""

import inspect
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.auth.passkeys import PasskeyManager

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _ClaimDB:
    """Fixed rows plus one tunable rowcount; raises on any unexpected write."""

    def __init__(self, reported):
        self.reported = reported
        self.claim_updates = []
        self.post_success_writes = []

    def fetch_one(self, sql, params=None):
        text = str(sql)
        if "auth_passkey_challenges" in text:
            return {
                "id": 7,
                "challenge_id": "challenge-1",
                "user_id": 1,
                "challenge_type": "authentication",
                "challenge": b"challenge-bytes",
                "expires_at": 4102444800000,
                "used": 0,
                "device_name": "device",
            }
        if "auth_passkeys" in text:
            return {
                "id": 9,
                "user_id": 1,
                "credential_id": "credential-1",
                "credential_public_key": b"public-key",
                "sign_count": 0,
                "device_name": "device",
                "backed_up": False,
                "revoked": 0,
            }
        raise AssertionError(f"unexpected read: {text}")

    def execute(self, sql, params=None):
        text = str(sql)
        if "auth_passkey_challenges" in text and "used = 1" in text:
            self.claim_updates.append(text)
            return _Cursor(self.reported)
        if "auth_passkeys" in text and "SET sign_count" in text:
            # Post-success bookkeeping, NOT an alternate claim path.
            self.post_success_writes.append(text)
            return _Cursor(1)
        # Any other write could be a fallback claimant that masks a fail-open.
        raise AssertionError(f"unexpected write (fallback claimant?): {text}")


def _manager(reported):
    db = _ClaimDB(reported)
    mgr = PasskeyManager(db, crypto=object())
    mgr._rp_id = "chat.example.com"
    mgr._config = {"origin": "https://chat.example.com"}
    return mgr, db


@pytest.mark.parametrize(
    "reported, allowed",
    [
        (None, False),
        (-1, False),
        (0, False),
        (False, False),
        (True, False),   # bool is an int subclass: the actual bypass
        (1, True),
    ],
    ids=["none", "negative", "zero", "false", "true", "one"],
)
def test_authentication_consume_rowcount_bool_matrix(reported, allowed):
    mgr, db = _manager(reported)
    with patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True), patch(
        "src.core.auth.passkeys.verify_authentication_response",
        return_value=SimpleNamespace(new_sign_count=1),
    ):
        if allowed:
            result = mgr.verify_authentication(
                "challenge-1", {"id": "credential-1"}
            )
            assert result["user_id"] == 1
        else:
            with pytest.raises(ValueError, match="already used"):
                mgr.verify_authentication(
                    "challenge-1", {"id": "credential-1"}
                )
            # A denied claim must not reach post-success bookkeeping.
            assert db.post_success_writes == []

    # The guarded claim was really attempted; no fallback claimant ran.
    assert len(db.claim_updates) == 1
    assert len(db.post_success_writes) == (1 if allowed else 0)


def test_authentication_guard_excludes_bool_in_committed_source():
    source = inspect.getsource(PasskeyManager.verify_authentication)
    segment = source[source.index("consume_rowcount"):]
    assert "not isinstance(consume_rowcount, int)" in segment
    assert "isinstance(consume_rowcount, bool)" in segment
    assert "consume_rowcount < 1" in segment
