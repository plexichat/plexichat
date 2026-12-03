"""Regression: admin role permission maps must be bounded at the schema gate.

The admin role create/update routes are gated by ``admin.roles``.  A caller
holding only that scope used to be able to submit an arbitrarily large
``permissions`` object (or a deeply nested value) because the schema accepted a
bare ``dict``.  Pydantic materialised the whole body before the closed-vocabulary
and delegation checks ran, so a permission-gated create became an unbounded
memory allocation.  These assertions are scalar/attribute checks on the schema.
"""

import pytest
from pydantic import ValidationError

from src.api.routes.admin.roles import RoleCreate, RoleUpdate

pytestmark = pytest.mark.unit

# Must match MAX_ROLE_PERMISSION_ENTRIES in the route module.  Kept literal so
# the test still imports (and fails on the DID-NOT-RAISE path) before the fix.
CAP = 64


def _oversized():
    return {f"scope_{i}": True for i in range(CAP + 1)}


def test_role_create_rejects_unbounded_permission_map():
    with pytest.raises(ValidationError):
        RoleCreate(name="huge", description="d", permissions=_oversized())


def test_role_update_rejects_unbounded_permission_map():
    with pytest.raises(ValidationError):
        RoleUpdate(permissions=_oversized())


def test_role_create_rejects_deeply_nested_permission_value():
    nested = {"admin.read": {"nested": "x" * 1000}}
    with pytest.raises(ValidationError):
        RoleCreate(name="deep", description="d", permissions=nested)


def test_full_delegable_vocabulary_still_accepted():
    from src.core.admin.permissions import DELEGABLE_PERMISSIONS

    payload = {scope: True for scope in DELEGABLE_PERMISSIONS}
    assert len(payload) <= CAP
    model = RoleCreate(name="full", description="d", permissions=payload)
    assert len(model.permissions) == len(payload)
