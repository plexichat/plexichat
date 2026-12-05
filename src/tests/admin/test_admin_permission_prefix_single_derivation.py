"""Regression: the wildcard scope prefix is derived once per permission check.

``_payloads_grant`` is the pure grant check shared by both ``check_permission``
read paths. It used to recompute ``required_permission.split('.')[0] + '.*'``
inside the per-role loop, so an admin holding several roles paid the identical
derivation once for every payload on every gate. The value depends only on the
requested scope, so it is now resolved once before the loop. The three grant
checks (super-admin ``*``, wildcard ``scope.*``, exact scope) are unchanged.
"""

from src.core.admin import permissions as perms


class _CountingScope(str):
    """A scope string that counts ``str.split`` calls made on it."""

    def __new__(cls, value, counter):
        obj = super().__new__(cls, value)
        obj.split_calls = 0
        obj.counter = counter
        return obj

    def split(self, sep=None, maxsplit=-1):
        self.split_calls += 1
        self.counter["n"] += 1
        return super().split(sep, maxsplit)


PAYLOADS = (
    {"users.read": True},
    {"admin.audit.read": True},
    {"metrics.read": True},
)


def test_wildcard_prefix_derived_once_for_multiple_roles():
    counter = {"n": 0}
    scope = _CountingScope("admin.audit.read", counter)

    assert perms._payloads_grant(PAYLOADS, scope) is True
    # Three role payloads used to trigger three identical splits; the hoisted
    # form derives the prefix exactly once for the whole check.
    assert scope.split_calls == 1
    assert counter["n"] == 1


def test_grant_semantics_unchanged_by_hoist():
    # super-admin wildcard
    assert perms._payloads_grant(({"*": True},), "users.delete") is True
    # scope wildcard, including on a later payload
    assert (
        perms._payloads_grant(({"users.read": True}, {"users.*": True}), "users.delete")
        is True
    )
    # exact scope
    assert perms._payloads_grant(({"users.read": True},), "users.read") is True
    # non-true values never grant
    assert perms._payloads_grant(({"users.read": 1},), "users.read") is False
    # non-dict payloads are skipped
    assert (
        perms._payloads_grant((None, "junk", {"users.read": True}), "users.read")
        is True
    )
    # no grant -> False, including an undotted scope
    assert perms._payloads_grant(({"users.read": True},), "users.delete") is False
    assert perms._payloads_grant(({"maintenance": True},), "maintenance") is True
    assert perms._payloads_grant((), "users.read") is False
