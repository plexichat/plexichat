"""Registration persists the default-permissions JSON from a module constant.

``register()`` runs on every signup. The default permission table is a fixed
module-level policy dict, so the JSON string written for a new user is
request-invariant. Previously ``permissions_to_json(DEFAULT_USER_PERMISSIONS)``
re-encoded the same dict on every registration; the hoisted constant computes
the identical value once at import.

Run with::

    pytest src/tests/auth/test_registration_permissions_json_hoist.py -q -n 0
"""

from unittest.mock import patch

from src.core.auth.managers import registration as registration_mod
from src.core.auth.permissions import (
    DEFAULT_USER_PERMISSIONS,
    permissions_to_json,
)


def test_default_permissions_json_is_a_hoisted_module_constant():
    """Stored JSON equals serializer output, derived once at import time."""
    constant = registration_mod._DEFAULT_USER_PERMISSIONS_JSON
    assert isinstance(constant, str)
    assert constant == permissions_to_json(DEFAULT_USER_PERMISSIONS)
    assert (
        "permissions_to_json"
        not in registration_mod.RegistrationMixin.register.__code__.co_names
    )


def test_register_never_recomputes_default_permissions_json(db, auth_manager):
    """A successful registration never re-calls the permissions serializer."""
    with patch.object(
        registration_mod,
        "permissions_to_json",
        side_effect=AssertionError("permissions JSON recomputed during register()"),
    ):
        user = auth_manager.register(
            "perf_perm_json_user",
            "perf_perm_json@example.com",
            "SecurePass123!",
        )

    assert user.permissions == DEFAULT_USER_PERMISSIONS
    row = db.fetch_one("SELECT permissions FROM auth_users WHERE id = ?", (user.id,))
    assert row is not None
    assert row["permissions"] == registration_mod._DEFAULT_USER_PERMISSIONS_JSON
