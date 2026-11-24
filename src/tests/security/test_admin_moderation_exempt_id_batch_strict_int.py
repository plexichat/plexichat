"""Admin moderation rule creation: every id in an exempt-id BATCH is strict.

``create_automod_rule`` funnelled the caller-supplied ``server_id`` through the
ASCII snowflake gate (``parse_id``), but still laundered the two *list* fields
with a bare ``int()`` comprehension::

    exempt_roles=[int(r) for r in body.exempt_roles] if body.exempt_roles else None,
    exempt_channels=[int(c) for c in body.exempt_channels] if body.exempt_channels else None,

``int()`` accepts bool/float/underscore-separated/Unicode-homoglyph/negative/
oversized tokens and turns them into a DIFFERENT id (``True``->1, ``5.9``->5,
``"1_2"``->12, ``"٤٢"``->42). The ``SnowflakeIDParam`` list schema rejects them
on the normal HTTP path, but a directly constructed body (or an internal caller
that bypasses Pydantic) reached the write and persisted the laundered id.
Exempt ids are consulted on every message check, so a malformed entry in the
batch silently exempts a role/channel the author never named.

The behavioral test is non-vacuous: a positive control proves the mock records
the real ``automod.create_rule`` call, then a hostile entry *inside an otherwise
valid batch* must be rejected with 400 and no rule write. A committed-tree ratchet
pins the per-id ``parse_id`` gate in HEAD.
"""

from __future__ import annotations

import ast
import asyncio
import subprocess
import textwrap
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

from src.api.routes.admin import moderation
from src.core import automod as automod_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_MODERATION_REL = "src/api/routes/admin/moderation.py"
_MODERATION_SRC = _REPO_ROOT / _MODERATION_REL

# Each hostile token is placed NEXT TO a valid id so the batch itself is
# non-empty and would be written in full before the fix.
HOSTILE_IDS = [
    True,  # bool -> 1
    False,  # bool -> 0
    5.9,  # float truncates to 5
    "٤٢",  # Arabic-Indic homoglyph -> 42
    "1_2",  # PEP 515 separator -> 12
    -1,  # negative -> out of snowflake range
    99000000000000000000,  # >64-bit -> out of snowflake range
]


def _req():
    return cast(Request, SimpleNamespace(client=SimpleNamespace(host="127.0.0.1")))


def _body(exempt_roles=None, exempt_channels=None):
    # Directly constructed body: bypasses Pydantic SnowflakeIDParam validation,
    # exactly the path the bare int() comprehension left unguarded.
    return SimpleNamespace(
        server_id="42",
        rule_type="keyword",
        name="r",
        config={},
        actions=[],
        exempt_roles=exempt_roles,
        exempt_channels=exempt_channels,
        priority=0,
        check_all=False,
        enabled=True,
    )


def _patch(monkeypatch, calls, actor=10):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, p: actor)

    def _record(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(id=1)

    monkeypatch.setattr(automod_core, "create_rule", _record)
    monkeypatch.setattr(moderation, "_rule_to_response", lambda rule: "created")


def test_valid_exempt_id_batch_is_recorded(monkeypatch):
    """Positive control: a genuine batch reaches the write with exact ids."""
    calls = []
    _patch(monkeypatch, calls)
    result = asyncio.run(
        moderation.create_automod_rule(
            _body(exempt_roles=["5", 7], exempt_channels=["9"]), _req()
        )
    )
    assert result == "created"
    assert len(calls) == 1
    assert calls[0]["exempt_roles"] == [5, 7]
    assert calls[0]["exempt_channels"] == [9]


@pytest.mark.parametrize("bad", HOSTILE_IDS, ids=repr)
def test_malformed_exempt_role_in_batch_rejected_before_write(monkeypatch, bad):
    calls = []
    _patch(monkeypatch, calls)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            moderation.create_automod_rule(
                _body(exempt_roles=["5", bad]), _req()
            )
        )
    assert exc.value.status_code == 400
    assert calls == [], "a laundered exempt role id reached the rule write"


@pytest.mark.parametrize("bad", HOSTILE_IDS, ids=repr)
def test_malformed_exempt_channel_in_batch_rejected_before_write(monkeypatch, bad):
    calls = []
    _patch(monkeypatch, calls)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            moderation.create_automod_rule(
                _body(exempt_channels=["9", bad]), _req()
            )
        )
    assert exc.value.status_code == 400
    assert calls == [], "a laundered exempt channel id reached the rule write"


# ---------------------------------------------------------------------------
# Ratchet: committed HEAD binds both list fields through parse_id, never int().
# ---------------------------------------------------------------------------


def _create_node(tree):
    return next(
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == "create_automod_rule"
    )


def _assignment_rhs(node, name):
    found = []
    for stmt in ast.walk(node):
        if isinstance(stmt, ast.Assign):
            found.append(ast.unparse(stmt.value))
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            found.append(ast.unparse(stmt.value))
    return [src for src in found if name in src]


def _detector_flags_bare_int():
    old = textwrap.dedent(
        """
        async def create_automod_rule(body, request):
            exempt_roles = [int(r) for r in body.exempt_roles]
            rule = automod.create_rule(exempt_roles=exempt_roles)
        """
    )
    return _assignment_rhs(_create_node(ast.parse(old)), "body.exempt_roles")


def test_detector_is_not_vacuous():
    assert any("int(" in src for src in _detector_flags_bare_int())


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


def test_committed_exempt_id_batches_use_parse_id():
    src = _git_show_head(_MODERATION_REL)
    node = _create_node(ast.parse(src))
    for field in ("exempt_roles", "exempt_channels"):
        binding = _assignment_rhs(node, f"body.{field}")
        assert binding, f"no assignment binds body.{field}"
        assert any("parse_id" in expr for expr in binding), (
            f"body.{field} is not routed through parse_id"
        )
        assert not any("int(" in expr for expr in binding), (
            f"bare int() reintroduced on body.{field}"
        )
