"""Onboarding role-whitelist grants: every id in a snapshot BATCH is strict.

``RoleAssignmentMixin.assign_roles_from_whitelist`` is the self-service role
grant used when a member completes a SELECT_ROLES onboarding step. The
whitelist is the only authorization on that path, so the grantability decision
is re-run at completion and its result is handed to the writer as a
``permission_snapshots`` mapping of role id -> exact stored permission blob.
The INSERT is bound to that blob with an ``EXISTS (... pr.permissions = ?)``
compare-and-swap.

The writer normalized the *batch of keys* with a bare ``int()`` dict
comprehension::

    snapshots = {int(k): v for k, v in permission_snapshots.items() if v is not None}

``int()`` accepts bool/float/homoglyph/underscore tokens and turns them into a
DIFFERENT snowflake id (``True``->1, ``6.9``->6, ``"٦"``->6). A hostile key in
an otherwise valid batch therefore slipped into the snapshot set under the
coerced id and supplied the CAS payload that authorized a ``srv_member_roles``
write for that id -- a role/permission grant the key never named. Per-id
``int()`` on the caller-selected ``role_id`` (a request-body list) had the same
problem.

The behavioral tests are non-vacuous: a positive control proves the fake DB
records real grants, then a hostile entry *inside a valid batch* must be
rejected with no assignment write. A committed-tree ratchet pins the per-id
``parse_id`` gate in HEAD.
"""

from __future__ import annotations

import ast
import contextlib
import subprocess
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.handlers.roles import assignments

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ASSIGNMENTS_REL = "src/core/servers/handlers/roles/assignments.py"

_SERVER = 900
_ACTOR = 42


def _role(rid, raw):
    return {
        "id": rid,
        "server_id": _SERVER,
        "is_default": False,
        "permissions": __import__("json").loads(raw),
        "permissions_raw": raw,
    }


ROLE_1 = _role(1, '{"messages.send": true}')
ROLE_5 = _role(5, '{"messages.send": true}')
ROLE_6 = _role(6, '{"messages.send": true, "channels.view": true}')


def _sqlite_int(value):
    """Mirror SQLite binding of a value to an INTEGER primary key column."""
    if isinstance(value, bool):
        return int(value)
    if type(value) is int:
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.lstrip("+-").isdigit():
            return int(text)
    return None


class _DB:
    def _permission_cache_key(self, prefix, key):
        if (
            prefix == self._permission_cache_prefix
            and isinstance(key, tuple)
            and len(key) == 3
        ):
            return f"perms:{int(key[0])}:{int(key[1])}:{int(key[2])}"
        return key

    def __init__(self, roles):
        self.roles = roles
        self.executed = []

    def begin_transaction(self):
        pass

    def commit(self):
        pass

    def rollback(self):
        pass

    def fetch_one(self, sql, params):
        if "FROM srv_roles" in sql:
            key = _sqlite_int(params[0])
            role = self.roles.get(key) if key is not None else None
            return dict(role) if role is not None else None
        return None

    def execute(self, sql, params):
        self.executed.append((sql, tuple(params)))
        rowcount = 1
        if "EXISTS" in sql:
            guard_id, snapshot = params[-2], params[-1]
            key = _sqlite_int(guard_id)
            role = self.roles.get(key) if key is not None else None
            if role is None or role["permissions_raw"] != snapshot:
                rowcount = 0
        return SimpleNamespace(rowcount=rowcount)


def _handler(roles):
    handler = assignments.RoleAssignmentMixin()
    handler.db = _DB(roles)
    handler.manager = SimpleNamespace(
        get_member=lambda server_id, user_id, member=None: SimpleNamespace(id=user_id),
        _buffered_audit=contextlib.nullcontext,
        _get_timestamp=lambda: 1000,
        _generate_id=lambda: 777,
        _log_audit=lambda *a, **k: None,
        _cache_invalidate=lambda *a, **k: None,
        _invalidate_roster_caches=lambda *a, **k: None,
        _permission_cache_prefix="perms",
    )
    return handler


@pytest.fixture(autouse=True)
def _safe_primitives(monkeypatch):
    monkeypatch.setattr(assignments, "validate_permission_dict", lambda d: None)
    monkeypatch.setattr(
        assignments, "has_permission", lambda perms, name: bool(perms.get(name))
    )
    monkeypatch.setattr(
        assignments,
        "get_channel_access_cache",
        lambda: SimpleNamespace(bump=lambda *a, **k: None),
    )


def test_valid_snapshot_batch_grants_roles():
    """Positive control: a genuine batch reaches two real assignment writes."""
    handler = _handler({5: ROLE_5, 6: ROLE_6})
    assigned = handler.assign_roles_from_whitelist(
        _ACTOR,
        _SERVER,
        [5, 6],
        [5, 6],
        permission_snapshots={
            5: ROLE_5["permissions_raw"],
            6: ROLE_6["permissions_raw"],
        },
    )
    assert assigned == [5, 6]
    assert len(handler.db.executed) == 2


# A hostile key that int() maps onto a real role id but parse_id rejects.
HOSTILE_SNAPSHOT_KEYS = [
    ("٦", 6),  # Arabic-Indic homoglyph -> 6
    (6.9, 6),  # non-integral float truncates to 6
    (True, 1),  # bool -> 1
]


@pytest.mark.parametrize("hostile_key, coerced_id", HOSTILE_SNAPSHOT_KEYS, ids=repr)
def test_hostile_key_in_snapshot_batch_rejected_before_grant(hostile_key, coerced_id):
    """A malformed key in a valid batch must not supply a CAS snapshot."""
    roles = {5: ROLE_5, 6: ROLE_6, 1: ROLE_1}
    handler = _handler(roles)
    snapshots = {
        5: ROLE_5["permissions_raw"],
        hostile_key: roles[coerced_id]["permissions_raw"],
    }
    with pytest.raises(PermissionDeniedError):
        handler.assign_roles_from_whitelist(
            _ACTOR,
            _SERVER,
            [5, coerced_id],
            [5, coerced_id],
            permission_snapshots=snapshots,
        )
    assert handler.db.executed == [], "a laundered snapshot key reached a role grant"


@pytest.mark.parametrize(
    "hostile_role_id, coerced_id",
    [(True, 1), (5.9, 5), ("٦", 6)],
    ids=repr,
)
def test_hostile_role_id_in_selected_batch_rejected_before_grant(
    hostile_role_id, coerced_id
):
    """A malformed entry in the caller-selected role-id list fails closed."""
    roles = {5: ROLE_5, 6: ROLE_6, 1: ROLE_1}
    handler = _handler(roles)
    snapshots = {rid: role["permissions_raw"] for rid, role in roles.items()}
    with pytest.raises(PermissionDeniedError):
        handler.assign_roles_from_whitelist(
            _ACTOR,
            _SERVER,
            [5, hostile_role_id],
            [5, hostile_role_id],
            permission_snapshots=snapshots,
        )
    assert handler.db.executed == [], "a laundered role id reached a role grant"


# ---------------------------------------------------------------------------
# Ratchet: committed HEAD binds the snapshot id batch through parse_id.
# ---------------------------------------------------------------------------


def _function_node(tree, name):
    return next(
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == name
    )


def _snapshot_binding(node):
    for candidate in ast.walk(node):
        if isinstance(
            candidate,
            (
                ast.DictComp,
                ast.ListComp,
                ast.SetComp,
                ast.GeneratorExp,
                ast.For,
                ast.AsyncFor,
            ),
        ):
            source = ast.unparse(candidate)
            if "permission_snapshots" in source:
                return source
    return None


def test_detector_is_not_vacuous():
    old = textwrap.dedent(
        """
        def assign_roles_from_whitelist(permission_snapshots):
            snapshots = {
                int(k): v for k, v in permission_snapshots.items() if v is not None
            }
        """
    )
    binding = _snapshot_binding(
        _function_node(ast.parse(old), "assign_roles_from_whitelist")
    )
    assert binding and "int(" in binding


def _git_show_head(path):
    proc = subprocess.run(
        ["git", "show", f"HEAD:{path}"],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, proc.stderr.strip()
    return proc.stdout


def test_committed_snapshot_id_batch_uses_parse_id():
    src = _git_show_head(_ASSIGNMENTS_REL)
    node = _function_node(ast.parse(src), "assign_roles_from_whitelist")
    binding = _snapshot_binding(node)
    assert binding, "no batch binding of permission_snapshots found in HEAD"
    assert "parse_id" in binding, "snapshot id batch is not routed through parse_id"
    assert "int(" not in binding, "bare int() reintroduced on the snapshot id batch"
    assert "parse_id(role_id" in src, "per-id role ids are not strictly parsed"
