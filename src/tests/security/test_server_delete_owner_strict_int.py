"""Server delete/transfer owner gates must require a genuine int owner id.

``_row_to_server`` copies ``srv_servers.owner_id`` verbatim from the row.  A
malformed-but-coercible value (7.0 for caller 7, ``True`` for caller 1, or
``"7"``) compared equal to that caller's genuine integer id under the loose
``server.owner_id != user_id`` gate in ``delete_server`` / ``transfer_ownership``.
That treated a non-owner as the owner and handed them an owner-only destructive
write.  The gate must fail closed when the row cannot attest to a plain int
owner.  ``type()`` (not ``isinstance``) also rejects ``bool``.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.core.servers.manager.server_ops import _is_genuine_server_owner

pytestmark = [pytest.mark.security, pytest.mark.unit]

_SOURCE = Path(__file__).resolve().parents[2] / "core/servers/manager/server_ops.py"


def test_genuine_int_owner_row():
    server = SimpleNamespace(owner_id=42)
    assert _is_genuine_server_owner(server, 42) is True
    assert _is_genuine_server_owner(server, 43) is False


@pytest.mark.parametrize("malformed", [42.0, True, "42", False, None, "42.0"])
def test_coercible_owner_row_denied(malformed):
    assert _is_genuine_server_owner(SimpleNamespace(owner_id=malformed), 42) is False


def test_missing_server_denied():
    assert _is_genuine_server_owner(None, 42) is False


def test_no_raw_owner_inequality_in_source():
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))
    raw = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.NotEq)
            and isinstance(node.left, ast.Attribute)
            and node.left.attr == "owner_id"
            and isinstance(node.left.value, ast.Name)
            and node.left.value.id == "server"
        ):
            raw.append(node.lineno)
    assert raw == [], f"raw server.owner_id != user_id gate remains at lines {raw}"
