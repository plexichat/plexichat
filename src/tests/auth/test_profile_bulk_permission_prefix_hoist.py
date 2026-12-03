"""Regression: the permission wildcard prefix vocabulary is derived once.

``ProfileMixin.update_user`` validates wildcard permission keys against the
set of top-level categories in the static ``PERMISSIONS`` catalog.  That set
was rebuilt with a set comprehension on every permission edit (every grant /
revoke, every admin provisioning call), even though the catalog is a module
constant that never changes at runtime.  The vocabulary is now a single
module-level frozenset.  These tests assert the shared value is exactly the
old per-call derivation (behaviour is unchanged) and that ``update_user`` no
longer builds a set on each invocation.
"""

from __future__ import annotations

import dis

import pytest

from src.core.auth.exceptions import InvalidPermissionError
from src.core.auth.managers import profile as profile_mod
from src.core.auth.managers.profile import ProfileMixin
from src.core.auth.permissions import PERMISSIONS

pytestmark = [pytest.mark.unit]


def test_valid_permission_prefixes_match_catalog():
    """The hoisted vocabulary equals the per-call derivation it replaced."""
    assert profile_mod._VALID_PERMISSION_PREFIXES == {
        p.split(".")[0] for p in PERMISSIONS
    }


def test_update_user_does_not_rebuild_prefix_set():
    """No per-call set construction remains in the update_user bytecode."""
    ops = [instr.opname for instr in dis.get_instructions(ProfileMixin.update_user)]
    assert ops.count("SET_ADD") == 0
    assert ops.count("BUILD_SET") == 0


class _StubDB:
    def __init__(self):
        self.executed = []

    def execute(self, sql, params=None):
        self.executed.append((str(sql), params))

    # update_user now wraps the authoritative write and its credential side
    # effects in one transaction; this stub only records SQL.
    def begin_transaction(self):
        pass

    def commit(self):
        pass

    def rollback(self):
        pass


class _StubUser:
    account_type = None


class _StubProfileMixin(ProfileMixin):
    def __init__(self):
        self._db = _StubDB()
        self._user = _StubUser()

    def get_user(self, user_id):
        return self._user

    def _get_timestamp(self):
        return 12345


def test_wildcard_validation_still_accepts_known_and_rejects_unknown():
    """Behaviour is unchanged after the hoist."""
    mixin = _StubProfileMixin()
    result = mixin.update_user(
        7, permissions={"messages.*": True}, allow_wildcards=True
    )
    assert result is mixin._user
    sql, params = mixin._db.executed[-1]
    assert "UPDATE auth_users" in sql
    assert "permissions = ?" in sql
    assert params[-1] == 7

    with pytest.raises(InvalidPermissionError):
        mixin.update_user(7, permissions={"bogus.*": True}, allow_wildcards=True)

    with pytest.raises(InvalidPermissionError):
        mixin.update_user(7, permissions={"bogus.key": True})
