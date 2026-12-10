"""Passkey revocation must not report success on an unproven rowcount.

``PasskeyManager.revoke_passkey`` gated its verdict on
``getattr(cursor, "rowcount", 0) == 0``.  A DB-API driver may report ``None`` or
``-1`` when it cannot determine the affected-row count, and ``bool`` is an
``int`` subclass, so a wrapper reporting ``True`` is not a row count either:
``None == 0``, ``-1 == 0`` and ``True == 0`` are all False and fell through as
success.  ``PasskeyMixin.revoke_passkey`` then revoked every session, cleared
``passkey_enabled`` for the last key and wrote a successful PASSKEY_REVOKED
audit row, while the credential row could still be live -- exactly the
lost/stolen-key remediation this path exists for.

Only an affirmative non-bool integer >= 1 proves the guarded UPDATE matched the
credential.  The DB double performs no write, so a fail-open verdict is visible
as ``revoke_passkey(...) is True`` while nothing was revoked.
"""

from unittest.mock import patch

import pytest

from src.core.auth.passkeys import PasskeyManager

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _RevokeDB:
    """Fixed COUNT row plus one tunable rowcount; raises on unexpected writes."""

    def __init__(self, reported_rowcount, remaining):
        self.reported_rowcount = reported_rowcount
        self.remaining = remaining
        self.revoke_updates = []
        self.enabled_updates = []

    def fetch_one(self, sql, params=None):
        text = " ".join(str(sql).split())
        if "COUNT(*)" in text and "auth_passkeys" in text:
            return {"count": self.remaining}
        raise AssertionError(f"unexpected read: {text}")

    def execute(self, sql, params=None):
        text = " ".join(str(sql).split())
        if text.startswith("UPDATE auth_passkeys SET revoked = 1"):
            self.revoke_updates.append(params)
            return _Cursor(self.reported_rowcount)
        if text.startswith("UPDATE auth_users SET passkey_enabled = 0"):
            self.enabled_updates.append(params)
            return _Cursor(1)
        raise AssertionError(f"unexpected write: {text}")


def _manager(reported_rowcount, remaining=1):
    db = _RevokeDB(reported_rowcount, remaining)
    return PasskeyManager(db, crypto=object()), db


@pytest.mark.parametrize(
    "reported, allowed",
    [
        (None, False),
        (-1, False),
        (0, False),
        (False, False),
        (True, False),  # bool is an int subclass: the actual bypass
        (1, True),
    ],
    ids=["none", "negative", "zero", "false", "true", "one"],
)
def test_revoke_rowcount_matrix(reported, allowed):
    mgr, db = _manager(reported)
    with patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True):
        assert mgr.revoke_passkey(1, 9) is allowed

    # The guarded UPDATE was really attempted; no fallback claimant ran.
    assert len(db.revoke_updates) == 1
    # A denied verdict must not run the "last key removed" side effect.
    assert db.enabled_updates == []


def test_last_passkey_cleared_only_on_affirmative_rowcount():
    mgr, db = _manager(1, remaining=0)
    with patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True):
        assert mgr.revoke_passkey(1, 9) is True
    assert db.enabled_updates == [(1,)]


def test_last_passkey_not_cleared_on_bool_rowcount():
    """The bypass in the wild: a bool rowcount must not clear account state."""
    mgr, db = _manager(True, remaining=0)
    with patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True):
        assert mgr.revoke_passkey(1, 9) is False
    assert db.enabled_updates == []


def test_revoke_guard_excludes_bool_in_source():
    import inspect

    source = inspect.getsource(PasskeyManager.revoke_passkey)
    segment = source[source.index("revoke_rowcount") :]
    assert "not isinstance(revoke_rowcount, int)" in segment
    assert "isinstance(revoke_rowcount, bool)" in segment
    assert "revoke_rowcount < 1" in segment
