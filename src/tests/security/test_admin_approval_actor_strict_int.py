"""SECURITY: approval-workflow actor ids must be genuine snowflakes.

``check_approval_required`` and ``_create_approval_request`` are core helpers
callable directly (no HTTP validation layer). Their actor id used to be
consumed/stored verbatim: SQLite INTEGER affinity promotes coercible values
into a *different, real* account id (``True`` -> 1, ``7.9`` -> 7, ``"7"`` ->
7). A direct caller could file an approval attributed to an account that
never filed it, or ride a forged id into the super-admin approval bypass.
Canonical decimal strings (the HTTP layer's ``SnowflakeID``) are normalised.

Run with: pytest -n 0 src/tests/security/test_admin_approval_actor_strict_int.py
"""

import pytest

from src.api.schemas.common import SnowflakeID
from src.core.admin import permissions as perm
from src.utils import encryption

pytestmark = pytest.mark.unit

CONFIG = {
    "approval_workflows": {
        "enabled": True,
        "single_admin_bypass": False,
    }
}


class _Result:
    rowcount = 1


class _FakeDB:
    """Captures writes without needing a live database."""

    def __init__(self, admin_count=5):
        self.admin_count = admin_count
        self.inserts = []

    def execute(self, sql, params=None):
        self.inserts.append((sql, tuple(params or ())))
        return _Result()

    def fetch_one(self, sql, params=()):
        return {"c": self.admin_count}

    def fetch_all(self, sql, params=()):
        return []


def test_validated_actor_accepts_genuine_ids():
    validate = perm._validated_approval_actor_id
    assert validate(1, "admin_id") == 1
    assert validate(2**62, "admin_id") == 2**62
    assert validate(2**63 - 1, "admin_id") == 2**63 - 1
    assert validate("7", "admin_id") == 7
    assert validate(SnowflakeID("9007199254740993"), "admin_id") == 9007199254740993


@pytest.mark.parametrize(
    "bad",
    [
        True,
        False,
        7.0,
        7.9,
        -1,
        0,
        2**63,
        None,
        b"7",
        [7],
        " 7 ",
        "7.0",
        "1,2",
        "",
    ],
)
def test_validated_actor_rejects_coercible_values(bad):
    with pytest.raises(ValueError):
        perm._validated_approval_actor_id(bad, "admin_id")


@pytest.mark.parametrize("bad", [True, False, 7.0, 7.9, -1, 0, 2**63])
def test_check_approval_required_rejects_forged_actor_before_any_check(bad, monkeypatch):
    db = _FakeDB()
    checked = []

    def _check(*args, **kwargs):
        checked.append(args)
        return perm.AdminPermission(has_permission=False)

    monkeypatch.setattr(perm, "check_permission", _check)
    result = perm.check_approval_required(bad, "users.delete", db, CONFIG)
    assert result.has_permission is False
    assert checked == [], "forged actor must never reach the permission/bypass check"
    assert db.inserts == [], "no approval request may be stored for a forged actor"


def test_create_request_rejects_forged_requester_before_insert():
    db = _FakeDB()
    with pytest.raises(ValueError):
        perm._create_approval_request(
            db, True, "users.delete", CONFIG["approval_workflows"]
        )
    assert db.inserts == []


def test_core_approval_flow_stores_genuine_actor(monkeypatch):
    db = _FakeDB()
    monkeypatch.setattr(
        perm,
        "check_permission",
        lambda *a, **k: perm.AdminPermission(has_permission=False),
    )
    monkeypatch.setattr(encryption, "generate_snowflake_id", lambda: 9001)

    result = perm.check_approval_required(
        SnowflakeID("7"), "users.delete", db, CONFIG
    )
    assert result.requires_approval is True
    assert len(db.inserts) == 1
    # admin_approvals INSERT binds (id, requested_by, action_type, ...).
    assert db.inserts[0][1][1] == 7
    assert type(db.inserts[0][1][1]) is int
