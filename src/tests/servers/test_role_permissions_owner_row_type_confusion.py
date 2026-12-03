"""Effective permission resolution must not grant on a malformed owner row.

``RolePermissionMixin.get_permissions`` reads the authoritative
``srv_servers.owner_id``, primes the shared ``_server_owner_cache_prefix`` and
derives ``is_owner`` from ``int(owner_id) == int(user_id)``. That owner flag
makes ``calculate_base_permissions`` return every server permission.

A malformed-but-coercible row -- ``"05"``, a padded string, ``5.9`` or ``True``
-- is laundered into a genuine int, granting full permissions to a non-owner
on the DB-hit call and on every later cache hit. Only a genuine integer id
from the authoritative row may attest to ownership or be primed into the
shared owner cache.
"""

import pytest

from src.core.servers.handlers.roles.permissions import RolePermissionMixin

pytestmark = pytest.mark.unit

_VIEW_AUDIT = "server.view_audit_log"


class _Mgr:
    _permission_cache_prefix = "perm"

    def _permission_cache_key(self, prefix, key):
        if (
            prefix == self._permission_cache_prefix
            and isinstance(key, tuple)
            and len(key) == 3
        ):
            return f"perms:{int(key[0])}:{int(key[1])}:{int(key[2])}"
        return key

    _server_owner_cache_prefix = "server_owner"

    def __init__(self):
        self.mem = {}
        self.owner_primes = []

    def _cache_get(self, prefix, key):
        return self.mem.get((prefix, key))

    def _cache_set(self, prefix, key, value):
        self.mem[(prefix, key)] = value
        if prefix == self._server_owner_cache_prefix:
            self.owner_primes.append(value)

    def _get_member_role_rows(self, server_id, user_id, member=None):
        return []

    def get_member(self, server_id, user_id):
        return None


class _DB:
    """Hand back the crafted srv_servers row; no roles, so only owner grants."""

    def __init__(self, owner_value):
        self.owner_value = owner_value

    def fetch_one(self, query, params=None):
        if "srv_servers" in query:
            return {"owner_id": self.owner_value}
        return None

    def fetch_all(self, query, params=None):
        return []


def _run(monkeypatch, owner_value, uid):
    # Isolate from Valkey so the authoritative-row and in-memory cache paths
    # are the ones under test.
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)
    service = RolePermissionMixin()
    service.manager = _Mgr()
    service.db = _DB(owner_value)
    perms = service.get_permissions(uid, 777)
    return perms, service.manager.owner_primes


_MALFORMED = [
    ("05", 5),  # leading-zero string: int() -> 5
    (" 5 ", 5),  # padded string
    ("5", 5),  # plain numeric string
    (5.9, 5),  # float truncates to 5
    (True, 1),  # bool coerces to 1
]


@pytest.mark.parametrize("owner_value, coerced_id", _MALFORMED)
def test_malformed_owner_row_does_not_grant_owner_permissions(
    monkeypatch, owner_value, coerced_id
):
    perms, _ = _run(monkeypatch, owner_value, coerced_id)
    assert perms.get(_VIEW_AUDIT, False) is False, (
        f"malformed owner_id {owner_value!r} was coerced into an owner grant "
        f"for user {coerced_id}"
    )


@pytest.mark.parametrize("owner_value, coerced_id", _MALFORMED)
def test_malformed_owner_is_not_laundered_into_owner_cache(
    monkeypatch, owner_value, coerced_id
):
    """A coerced value must never be primed as a genuine owner id."""
    _, primes = _run(monkeypatch, owner_value, coerced_id)
    assert primes == [], (
        f"malformed owner_id {owner_value!r} was laundered into genuine-int "
        f"owner cache value(s): {primes}"
    )


def test_genuine_integer_owner_still_grants(monkeypatch):
    """Non-vacuity: the real owner gets every permission and a genuine prime."""
    perms, primes = _run(monkeypatch, 5, 5)
    assert perms.get(_VIEW_AUDIT, False) is True
    assert primes == [5]


def test_non_owner_integer_row_fails_closed(monkeypatch):
    perms, primes = _run(monkeypatch, 7, 5)
    assert perms.get(_VIEW_AUDIT, False) is False
    assert primes == [7]  # genuine ints are still cached for real owners
