"""Regression: privileged server role permission maps must be bounded at the schema gate.

``RoleCreateRequest.permissions`` and ``RoleUpdateRequest.permissions`` are
unbounded ``Dict[str, Any]`` fields. FastAPI parses the request body into these
Pydantic models *before* the handler calls
``require_permission(current_user.user_id, sid, "roles.manage")`` and before the
core ``validate_permission_dict`` check runs. A caller holding only that single
scope can therefore submit an arbitrarily large map that Pydantic materialises
in memory, after which the role create/update path persists it as a JSON blob.
The known server-permission vocabulary is small, so a modest entry ceiling is
sufficient. Assertions are scalar/attribute checks on the schema only.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.servers import RoleCreateRequest, RoleUpdateRequest

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Mirrors the intended ceiling for server role permission-map entries.
MAX_ENTRIES = 64


def _oversized():
    return {f"messages.read_{i}": True for i in range(MAX_ENTRIES + 1)}


def test_role_create_rejects_unbounded_permission_map():
    with pytest.raises(ValidationError):
        RoleCreateRequest(name="huge", permissions=_oversized())


def test_role_update_rejects_unbounded_permission_map():
    with pytest.raises(ValidationError):
        RoleUpdateRequest(permissions=_oversized())


def test_typical_permission_map_still_accepted():
    payload = {"messages.read": True, "messages.send": True}
    assert RoleCreateRequest(name="ok", permissions=payload).permissions == payload
