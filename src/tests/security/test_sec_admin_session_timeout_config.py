"""Admin session lifetime must honour ``admin_ui.session_timeout_minutes``.

The knob is declared in ``config_defaults`` and documented as the admin
session timeout (``docs/security.md``, ``docs/admin/security.md``,
``docs/admin-hardening.md``), but ``SessionMixin.create_session`` kept a
hard-coded eight-hour default and never read it: an operator who shortened
the timeout still got eight-hour admin sessions, and one who raised it got
no effect either. Resolve the configured value at the single mint point,
keep an explicit ``expires_hours`` override for callers that need a fixed
budget, and guard the shape statically so a literal default cannot silently
shadow the knob again.
"""

from __future__ import annotations

import ast
import textwrap
import time
from pathlib import Path
from typing import Any, Dict, List, Set

import pytest

import utils.config as config
from src.config_defaults import get_default_config
from src.core.admin.auth import create_session, validate_session

REPO_ROOT = Path(__file__).resolve().parents[3]
SESSION_MODULE = "src/core/admin/auth/session_mixin.py"
WRAPPER_MODULE = "src/core/admin/auth/__init__.py"

pytestmark = [pytest.mark.security, pytest.mark.unit]

#: The shipped default, derived so a config_defaults edit fails here too.
DEFAULT_MINUTES = int(
    get_default_config(version="admin-session-timeout-guard")["admin_ui"][
        "session_timeout_minutes"
    ]
)

_ADMIN_ID = 918273645


# ---------------------------------------------------------------------------
# Runtime behaviour: the minted row's expiry follows the configured value
# ---------------------------------------------------------------------------


def _patch_admin_ui(monkeypatch, section: Dict[str, Any]) -> None:
    """Serve ``section`` for ``config.get("admin_ui")``; keep everything else."""
    original_get = config.get

    def fake_get(key: str, default: Any = None) -> Any:
        if key == "admin_ui":
            return section
        return original_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)


def _make_admin(db) -> int:
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (
            _ADMIN_ID,
            "timeout_probe",
            "!",
            "timeout_probe@example.com",
            int(time.time()),
        ),
    )
    return _ADMIN_ID


def _session_ttl_seconds(db, admin_id: int) -> int:
    row = db.fetch_one(
        "SELECT created_at, expires_at FROM admin_sessions WHERE admin_id = ?",
        (admin_id,),
    )
    assert row is not None
    return int(row["expires_at"]) - int(row["created_at"])


def test_configured_timeout_bounds_the_minted_session(db, monkeypatch):
    admin_id = _make_admin(db)
    _patch_admin_ui(monkeypatch, {"session_timeout_minutes": 37})

    token = create_session(db, admin_id)

    assert _session_ttl_seconds(db, admin_id) == 37 * 60
    assert validate_session(db, token) == admin_id


def test_missing_knob_falls_back_to_documented_default(db, monkeypatch):
    admin_id = _make_admin(db)
    _patch_admin_ui(monkeypatch, {})

    create_session(db, admin_id)

    assert _session_ttl_seconds(db, admin_id) == DEFAULT_MINUTES * 60


@pytest.mark.parametrize(
    "raw", [0, -1, None, "not-a-minute", True, [], {}, 1.9, float("inf")]
)
def test_malformed_timeout_falls_back_to_documented_default(db, monkeypatch, raw):
    admin_id = _make_admin(db)
    _patch_admin_ui(monkeypatch, {"session_timeout_minutes": raw})

    create_session(db, admin_id)

    assert _session_ttl_seconds(db, admin_id) == DEFAULT_MINUTES * 60


def test_explicit_expires_hours_still_wins_over_config(db, monkeypatch):
    admin_id = _make_admin(db)
    _patch_admin_ui(monkeypatch, {"session_timeout_minutes": 37})

    create_session(db, admin_id, 2)

    assert _session_ttl_seconds(db, admin_id) == 2 * 3600


# ---------------------------------------------------------------------------
# Static guard: the mint point must resolve the knob and derive expiry from it
# ---------------------------------------------------------------------------


def _function(tree: ast.AST, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    raise AssertionError(f"function {name!r} not found")


def _own_scope(fn: ast.FunctionDef | ast.AsyncFunctionDef):
    """Nodes in ``fn``'s own scope, never inside a nested function/class."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _literal_defaults(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Dict[str, str]:
    positional = fn.args.posonlyargs + fn.args.args
    defaults: List[ast.expr | None] = [None] * (
        len(positional) - len(fn.args.defaults)
    ) + list(fn.args.defaults)
    found: Dict[str, str] = {}
    for arg, default in zip(positional, defaults):
        if default is not None and not (
            isinstance(default, ast.Constant) and default.value is None
        ):
            found[arg.arg] = ast.unparse(default)
    for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
        if default is not None and not (
            isinstance(default, ast.Constant) and default.value is None
        ):
            found[arg.arg] = ast.unparse(default)
    return found


def _calls_with_string_argument(node: ast.AST, value: str) -> List[ast.Call]:
    return [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call)
        and any(
            isinstance(argument, ast.Constant) and argument.value == value
            for argument in call.args
        )
    ]


def _assigned_values(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Dict[str, List[ast.expr]]:
    assigned: Dict[str, List[ast.expr]] = {}
    for node in _own_scope(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, []).append(node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            assigned.setdefault(node.target.id, []).append(node.value)
    return assigned


def _mentions_resolved_ttl(value: ast.expr, ttl_names: Set[str]) -> bool:
    for node in ast.walk(value):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_configured_session_timeout_minutes"
        ):
            return True
    referenced = {node.id for node in ast.walk(value) if isinstance(node, ast.Name)}
    return bool(referenced & ttl_names)


def _mint_violations(source: str) -> List[str]:
    """Ways ``create_session`` stops honouring the configured timeout."""
    tree = ast.parse(textwrap.dedent(source))
    create = _function(tree, "create_session")
    violations: List[str] = []

    defaults = _literal_defaults(create)
    if "expires_hours" in defaults:
        violations.append(
            "expires_hours: literal default "
            f"{defaults['expires_hours']} shadows admin_ui.session_timeout_minutes"
        )

    readers = _calls_with_string_argument(tree, "session_timeout_minutes")
    if not readers:
        violations.append("admin_ui.session_timeout_minutes is never read")
    elif not _calls_with_string_argument(tree, "admin_ui"):
        violations.append(
            "session_timeout_minutes is read without the admin_ui section"
        )

    assigned = _assigned_values(create)
    ttl_names = {
        name
        for name, values in assigned.items()
        if any(_mentions_resolved_ttl(value, set()) for value in values)
    }
    if not any(
        _mentions_resolved_ttl(value, ttl_names)
        for value in assigned.get("expires", [])
    ):
        violations.append(
            "create_session does not derive expires_at from the resolved timeout"
        )
    return violations


def _forwards_expires_hours(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    for node in ast.walk(fn):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "create_session"
        ):
            continue
        if any(
            isinstance(argument, ast.Name) and argument.id == "expires_hours"
            for argument in node.args
        ):
            return True
        if any(keyword.arg == "expires_hours" for keyword in node.keywords):
            return True
    return False


def _wrapper_violations(source: str) -> List[str]:
    """Ways the module-level wrapper stops forwarding the caller's override."""
    tree = ast.parse(textwrap.dedent(source))
    wrapper = _function(tree, "create_session")
    violations: List[str] = []
    defaults = _literal_defaults(wrapper)
    if "expires_hours" in defaults:
        violations.append(
            "expires_hours: literal default "
            f"{defaults['expires_hours']} shadows admin_ui.session_timeout_minutes"
        )
    if not _forwards_expires_hours(wrapper):
        violations.append("expires_hours is not forwarded to AdminAuth.create_session")
    return violations


def _source(relative_path: str) -> str:
    return (REPO_ROOT / relative_path).read_text(encoding="utf-8")


def test_mint_point_resolves_configured_timeout():
    assert _mint_violations(_source(SESSION_MODULE)) == []


def test_module_wrapper_does_not_shadow_configured_timeout():
    assert _wrapper_violations(_source(WRAPPER_MODULE)) == []


# Non-vacuity: the detectors must flag the historical pre-fix shapes ...

_PRE_FIX_MINT = """
def create_session(self, admin_id: int, expires_hours: int = 8) -> str:
    now = int(time.time())
    expires = now + (expires_hours * 3600)
"""

_FIXED_MINT = """
def _configured_session_timeout_minutes() -> int:
    import utils.config as config
    admin_ui = config.get("admin_ui", {}) or {}
    raw = admin_ui.get("session_timeout_minutes", 480)
    return int(raw)

def create_session(self, admin_id, expires_hours=None) -> str:
    now = int(time.time())
    ttl_seconds = (
        _configured_session_timeout_minutes() * 60
        if expires_hours is None
        else int(expires_hours * 3600)
    )
    expires = now + ttl_seconds
"""

# ... and so must a shape that reads the knob but never uses it.
_READ_ONLY_MINT = """
def _configured_session_timeout_minutes() -> int:
    import utils.config as config
    return config.get("admin_ui", {}).get("session_timeout_minutes", 480)

def create_session(self, admin_id, expires_hours=None) -> str:
    now = int(time.time())
    expires = now + (expires_hours * 3600)
"""

_PRE_FIX_WRAPPER = """
def create_session(db, admin_id, expires_hours=8):
    return _get_auth().create_session(admin_id, expires_hours)
"""

_FIXED_WRAPPER = """
def create_session(db, admin_id, expires_hours=None):
    return _get_auth().create_session(admin_id, expires_hours)
"""

_DROPPING_WRAPPER = """
def create_session(db, admin_id, expires_hours=None):
    return _get_auth().create_session(admin_id)
"""


def test_guard_flags_the_historical_mint_shape():
    violations = _mint_violations(_PRE_FIX_MINT)
    assert any("literal default" in violation for violation in violations), violations
    assert any("never read" in violation for violation in violations), violations


def test_guard_flags_a_mint_that_reads_but_ignores_the_knob():
    assert _mint_violations(_READ_ONLY_MINT) == [
        "create_session does not derive expires_at from the resolved timeout"
    ]


def test_guard_accepts_the_fixed_mint_shape():
    assert _mint_violations(_FIXED_MINT) == []


def test_guard_flags_the_historical_wrapper_shape():
    assert any(
        "literal default" in violation
        for violation in _wrapper_violations(_PRE_FIX_WRAPPER)
    )


def test_guard_flags_a_wrapper_that_drops_the_override():
    assert _wrapper_violations(_DROPPING_WRAPPER) == [
        "expires_hours is not forwarded to AdminAuth.create_session"
    ]


def test_guard_accepts_the_fixed_wrapper_shape():
    assert _wrapper_violations(_FIXED_WRAPPER) == []
