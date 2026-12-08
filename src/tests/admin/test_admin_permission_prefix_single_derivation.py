"""Regression: the wildcard scope prefix is derived once per permission check.

``_payloads_grant`` is the pure grant check shared by both ``check_permission``
read paths. It used to recompute ``required_permission.split('.')[0] + '.*'``
inside the per-role loop, so an admin holding several roles paid the identical
derivation once for every payload on every gate. The value depends only on the
requested scope, so it is now resolved once before the loop. The three grant
checks (super-admin ``*``, wildcard ``scope.*``, exact scope) are unchanged.
"""

import pytest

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


class TestWildcardGrantBoundaries:
    """A stored wildcard only grants inside its own dotted namespace.

    The prefix check is textual (``first_segment + '.*'``), so these cases pin
    the dot boundary: a wildcard never leaks into a lookalike family, never
    matches the bare namespace itself, and a deeper stored wildcard is not
    expanded beyond the single level the vocabulary actually delegates.
    """

    @pytest.mark.parametrize(
        ("payloads", "required", "expected"),
        [
            # Exact family wildcard grants its leaves.
            (({"admin.*": True},), "admin.roles", True),
            (({"reports.*": True},), "reports.read", True),
            # ... but not a sibling family sharing the string prefix.
            (({"admin.*": True},), "adminx.roles", False),
            (({"reports.*": True},), "reportsx.read", False),
            # ... and not the bare undotted namespace.
            (({"reports.*": True},), "reports", False),
            # Only one wildcard level is honoured: the derived prefix is the
            # first segment, so a deeper stored wildcard cannot widen a gate.
            (({"admin.security.*": True},), "admin.security.devices", False),
            # An exact leaf never grants a longer scope.
            (({"users.read": True},), "users.read.extra", False),
            # The full wildcard is the only one that crosses families.
            (({"*": True},), "maintenance", True),
            # Grants are strict booleans; truthy strings/ints never grant.
            (({"*": "true"},), "users.read", False),
            (({"*": 1},), "users.read", False),
        ],
    )
    def test_wildcard_matches_only_its_namespace(
        self, payloads, required, expected
    ):
        assert perms._payloads_grant(payloads, required) is expected
