"""Static guard: setup/init paths must not shadow config behind literal defaults.

Two hand-fixed bugs motivate the registries below:

* ``2f205163`` -- ``websocket.setup()`` accepted the tuning knobs declared in
  ``config_defaults.websocket`` but kept hard-coded parameter defaults.  The
  only production caller passed none of them, so every operator override was
  silently shadowed by the signature.
* ``56d61cdf`` -- ``compact_messages_enabled`` was accepted by the settings
  service and repository but omitted from ``MessagingManager`` and the
  module-level wrapper, so a PATCH carrying the compact-messages toggle raised
  ``TypeError`` and the setting never persisted.

Everything here is static (AST/signature inspection), so the guard fails on
the regressing shape itself rather than only when a runtime path happens to
execute.  Every detector also has a non-vacuity self-test that feeds it the
historical pre-fix shape.
"""

from __future__ import annotations

import ast
import inspect
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Set, Tuple

import pytest

from src.config_defaults import get_default_config

REPO_ROOT = Path(__file__).resolve().parents[3]

_WEBSOCKET_KEYS = (
    "heartbeat_interval_ms",
    "session_timeout_ms",
    "max_connections_per_user",
    "rate_limit_per_minute",
)

#: setup()/init entry points that must resolve a config section instead of
#: keeping hard-coded parameter defaults for the section's keys.
CONFIG_ENTRY_POINTS: Dict[str, Dict[str, Any]] = {
    "src/api/websocket/__init__.py": {
        "function": "setup",
        "section": "websocket",
        "keys": _WEBSOCKET_KEYS,
        "fallback_map": "_SETUP_TUNING_DEFAULTS",
    },
}


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------


def _config_section(section: str) -> Mapping[str, Any]:
    node: Any = get_default_config(version="static-guard")
    for part in section.split("."):
        node = node[part]
    assert isinstance(node, dict)
    return node


def _function(tree: ast.AST, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    raise AssertionError(f"function {name!r} not found")


def _parameter_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> List[str]:
    args = fn.args
    return [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _literal_defaults(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Dict[str, str]:
    """Non-``None`` parameter defaults, as source text."""
    positional = fn.args.posonlyargs + fn.args.args
    defaults: List[ast.expr | None] = [None] * (
        len(positional) - len(fn.args.defaults)
    ) + list(fn.args.defaults)
    found: Dict[str, str] = {}
    for arg, default in zip(positional, defaults):
        if default is not None and not _is_none(default):
            found[arg.arg] = ast.unparse(default)
    for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
        if default is not None and not _is_none(default):
            found[arg.arg] = ast.unparse(default)
    return found


def _assigned_values(statement: ast.stmt, name: str) -> List[ast.expr]:
    if isinstance(statement, ast.Assign):
        targets, value = statement.targets, statement.value
    elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
        targets, value = [statement.target], statement.value
    else:
        return []
    if any(isinstance(target, ast.Name) and target.id == name for target in targets):
        return [value]
    return []


def _resolved_from_guard(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Dict[str, Set[str]]:
    """Config keys a parameter is resolved from inside ``if <param> is None``.

    That guard is the shape that lets an operator override win while an
    explicit argument still takes precedence: ``param = resolve(section, key)``
    only runs when the caller omitted ``param``.
    """
    resolved: Dict[str, Set[str]] = {}
    for node in ast.walk(fn):
        if not isinstance(node, ast.If):
            continue
        test = node.test
        if not (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Is)
            and len(test.comparators) == 1
            and _is_none(test.comparators[0])
        ):
            continue
        param = test.left.id
        for statement in node.body:
            for value in _assigned_values(statement, param):
                for sub in ast.walk(value):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        resolved.setdefault(param, set()).add(sub.value)
    return resolved


def _reads_config_section(tree: ast.AST, section: str) -> bool:
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == section
        ):
            return True
    return False


def _assigned_dict(tree: ast.AST, name: str) -> Dict[Any, Any]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name
            for target in node.targets
        ):
            value = ast.literal_eval(node.value)
            assert isinstance(value, dict)
            return value
    raise AssertionError(f"{name} assignment not found")


def _shadowing_violations(
    source: str,
    function: str,
    section: str,
    expected_keys: Sequence[str],
) -> List[str]:
    """Ways ``function`` lets hard-coded defaults shadow ``section`` config."""
    tree = ast.parse(textwrap.dedent(source))
    fn = _function(tree, function)
    section_keys = set(_config_section(section))
    params = set(_parameter_names(fn))
    defaults = _literal_defaults(fn)
    resolved = _resolved_from_guard(fn)

    violations: List[str] = []
    for key in expected_keys:
        if key not in section_keys:
            violations.append(f"{key}: not declared in config_defaults.{section}")
            continue
        if key not in params:
            violations.append(f"{key}: not a {function}() parameter")
            continue
        if key in defaults:
            violations.append(f"{key}: literal default {defaults[key]} shadows config")
        if key not in resolved.get(key, set()):
            violations.append(f"{key}: never resolved from config when omitted")
    for key in sorted(params & section_keys - set(expected_keys)):
        # A newly config-backed parameter must be registered here, otherwise
        # the guard would silently stop covering it.
        violations.append(
            f"{key}: config-backed parameter missing from the guard registry"
        )
    return violations


# ---------------------------------------------------------------------------
# Config-backed setup()/init entry points
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("relative_path", sorted(CONFIG_ENTRY_POINTS))
def test_config_entry_point_resolves_instead_of_shadowing(relative_path: str):
    spec = CONFIG_ENTRY_POINTS[relative_path]
    source = (REPO_ROOT / relative_path).read_text(encoding="utf-8")
    tree = ast.parse(source)

    assert _reads_config_section(tree, spec["section"]), (
        f"{relative_path} no longer reads the {spec['section']!r} config section"
    )
    violations = _shadowing_violations(
        source, spec["function"], spec["section"], spec["keys"]
    )
    assert not violations, (
        f"{relative_path}:{spec['function']} shadows {spec['section']} config: "
        f"{violations}"
    )


@pytest.mark.parametrize("relative_path", sorted(CONFIG_ENTRY_POINTS))
def test_entry_point_fallback_defaults_match_shipped_config(relative_path: str):
    """The fallback map must not drift from ``config_defaults``."""
    spec = CONFIG_ENTRY_POINTS[relative_path]
    tree = ast.parse((REPO_ROOT / relative_path).read_text(encoding="utf-8"))
    fallbacks = _assigned_dict(tree, spec["fallback_map"])
    section = _config_section(spec["section"])
    expected = {key: section[key] for key in spec["keys"]}
    assert fallbacks == expected, (
        f"{spec['fallback_map']} drifted from config_defaults.{spec['section']}: "
        f"{fallbacks} != {expected}"
    )


# Non-vacuity: the detector must flag the historical signature ...
_PRE_FIX_WEBSOCKET_SETUP = """
def setup(
    auth_module=None,
    events_module=None,
    presence_module=None,
    servers_module=None,
    heartbeat_interval_ms: int = 45000,
    session_timeout_ms: int = 60000,
    max_connections_per_user: int = 5,
    rate_limit_per_minute: int = 120,
) -> None:
    ...
"""

# ... and accept the fixed resolution shape.
_FIXED_WEBSOCKET_SETUP = """
def setup(heartbeat_interval_ms=None) -> None:
    tuning = _websocket_tuning()
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _tuning_value(tuning, "heartbeat_interval_ms")
"""


def test_guard_flags_the_historical_websocket_signature():
    violations = _shadowing_violations(
        _PRE_FIX_WEBSOCKET_SETUP, "setup", "websocket", _WEBSOCKET_KEYS
    )
    flagged = {violation.split(":", 1)[0] for violation in violations}
    assert flagged == set(_WEBSOCKET_KEYS)
    shadowed = {
        violation.split(":", 1)[0]
        for violation in violations
        if "shadows config" in violation
    }
    assert shadowed == set(_WEBSOCKET_KEYS)


def test_guard_flags_a_none_default_that_is_never_resolved():
    source = "def setup(heartbeat_interval_ms=None):\n    pass\n"
    assert _shadowing_violations(
        source, "setup", "websocket", ("heartbeat_interval_ms",)
    ) == ["heartbeat_interval_ms: never resolved from config when omitted"]


def test_guard_accepts_the_fixed_resolution_shape():
    assert (
        _shadowing_violations(
            _FIXED_WEBSOCKET_SETUP, "setup", "websocket", ("heartbeat_interval_ms",)
        )
        == []
    )


# ---------------------------------------------------------------------------
# Settings wrapper forwarding chains
# ---------------------------------------------------------------------------


def _signature_parameter_names(callable_obj: Any) -> List[str]:
    return [
        name
        for name in inspect.signature(callable_obj).parameters
        if name not in {"self", "cls"}
    ]


def _call_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _forwarding_gaps(
    source: str,
    function: str,
    callee: str,
    expected: Sequence[str],
) -> List[str]:
    """Fields ``expected`` that ``function`` does not hand to ``callee``."""
    tree = ast.parse(textwrap.dedent(source))
    fn = _function(tree, function)
    calls = [
        node
        for node in ast.walk(fn)
        if isinstance(node, ast.Call) and _call_name(node.func) == callee
    ]
    assert len(calls) == 1, f"expected exactly one {callee}() call, found {len(calls)}"
    call = calls[0]

    gaps: List[str] = []
    for index, argument in enumerate(call.args):
        if index >= len(expected):
            gaps.append(f"extra positional argument {ast.unparse(argument)}")
        elif not (isinstance(argument, ast.Name) and argument.id == expected[index]):
            gaps.append(
                f"position {index} forwards {ast.unparse(argument)}, "
                f"expected {expected[index]}"
            )
    for keyword in call.keywords:
        if keyword.arg is None:
            gaps.append("**kwargs hides the forwarded fields")
        elif keyword.arg not in expected:
            gaps.append(f"unknown keyword argument {keyword.arg}")
    covered = set(expected[: len(call.args)]) | {
        keyword.arg for keyword in call.keywords if keyword.arg
    }
    gaps.extend(f"missing {name}" for name in expected if name not in covered)
    return gaps


def _repo_source(callable_obj: Any) -> Tuple[str, str]:
    path = Path(callable_obj.__code__.co_filename)
    return str(path), path.read_text(encoding="utf-8")


def test_message_settings_wrapper_chain_forwards_every_field():
    """The service -> manager -> module wrapper chain must stay complete."""
    from src.core import messaging
    from src.core.messaging.manager import MessagingManager
    from src.core.messaging.services.user_settings import UserSettingsService

    service_fields = _signature_parameter_names(
        UserSettingsService.update_message_settings
    )
    manager_fields = _signature_parameter_names(
        MessagingManager.update_user_message_settings
    )
    wrapper_fields = _signature_parameter_names(messaging.update_user_message_settings)

    assert set(service_fields) <= set(manager_fields), (
        "MessagingManager.update_user_message_settings dropped service fields: "
        f"{sorted(set(service_fields) - set(manager_fields))}"
    )
    assert set(manager_fields) <= set(wrapper_fields), (
        "src.core.messaging.update_user_message_settings dropped manager fields: "
        f"{sorted(set(manager_fields) - set(wrapper_fields))}"
    )

    manager_path, manager_source = _repo_source(
        MessagingManager.update_user_message_settings
    )
    assert not _forwarding_gaps(
        manager_source,
        "update_user_message_settings",
        "update_message_settings",
        service_fields,
    ), f"{manager_path} does not forward every settings field"

    wrapper_path, wrapper_source = _repo_source(messaging.update_user_message_settings)
    assert not _forwarding_gaps(
        wrapper_source,
        "update_user_message_settings",
        "update_user_message_settings",
        manager_fields,
    ), f"{wrapper_path} does not forward every settings field"


_PRE_FIX_MANAGER_FORWARD = """
class MessagingManager:
    def update_user_message_settings(
        self, user_id, typing_indicators_enabled=None
    ):
        return self._user_settings_svc.update_message_settings(
            user_id,
            typing_indicators_enabled,
        )
"""


def test_forwarding_guard_flags_the_historical_messaging_omission():
    gaps = _forwarding_gaps(
        _PRE_FIX_MANAGER_FORWARD,
        "update_user_message_settings",
        "update_message_settings",
        ["user_id", "typing_indicators_enabled", "compact_messages_enabled"],
    )
    assert gaps == ["missing compact_messages_enabled"]
