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


def _scoped_nodes(fn: ast.FunctionDef | ast.AsyncFunctionDef):
    """Nodes in ``fn``'s own scope, never inside a nested function or class.

    A guard that only fires inside a nested helper does not resolve the
    outer parameter, so nested scopes must not be credited.
    """
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _is_none_guard(test: ast.expr, param: str) -> bool:
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == param
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Is)
        and len(test.comparators) == 1
        and _is_none(test.comparators[0])
    )


def _literal_fallback(value: ast.expr, key: str) -> bool:
    """Non-``None`` literals that can replace a configured value.

    The key itself appears as a string literal in a genuine resolution
    (``resolve(section, "key")``); any other literal is a hard-coded
    fallback that shadows config when it applies:
    ``section.get(key, 45000)``, ``section.get(key) or 45000``,
    ``param if param is None else 45000``.
    """
    for sub in ast.walk(value):
        if isinstance(sub, ast.Constant) and sub.value is not None:
            if isinstance(sub.value, str) and sub.value == key:
                continue
            return True
    return False


def _key_arguments(value: ast.expr) -> Set[str]:
    """String arguments handed to calls in ``value``."""
    keys: Set[str] = set()
    for sub in ast.walk(value):
        if not isinstance(sub, ast.Call):
            continue
        for argument in sub.args:
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                keys.add(argument.value)
        for keyword in sub.keywords:
            if isinstance(keyword.value, ast.Constant) and isinstance(
                keyword.value.value, str
            ):
                keys.add(keyword.value.value)
    return keys


def _resolved_from_guard(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Dict[str, Set[str]]:
    """Config keys a parameter is genuinely resolved from.

    That guard is the shape that lets an operator override win while an
    explicit argument still takes precedence: ``param = resolve(section, key)``
    only runs when the caller omitted ``param``. Every assignment to the
    parameter inside the guard must name the key in a call and must not carry
    a literal fallback; one shadowing assignment disqualifies the parameter.
    """
    resolved: Dict[str, Set[str]] = {}
    shadowed: Set[str] = set()
    for node in _scoped_nodes(fn):
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
            continue
        if not isinstance(node.test.left, ast.Name):
            continue
        param = node.test.left.id
        if not _is_none_guard(node.test, param):
            continue
        for statement in node.body:
            for value in _assigned_values(statement, param):
                keys = _key_arguments(value)
                if keys and not _literal_fallback(value, param):
                    resolved.setdefault(param, set()).update(keys)
                else:
                    shadowed.add(param)
    for param in shadowed:
        resolved.pop(param, None)
    return resolved


def _shadowing_use_sites(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, param: str
) -> List[str]:
    """``param or 45000`` / ``param if cond else 45000`` expressions."""
    hits: List[str] = []
    for node in _scoped_nodes(fn):
        if not isinstance(node, (ast.BoolOp, ast.IfExp)):
            continue
        names = {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}
        if param in names and _literal_fallback(node, param):
            hits.append(ast.unparse(node))
    return hits


def _reassigned_outside_guard(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, param: str
) -> List[str]:
    """Values assigned to ``param`` after its ``is None`` guard.

    A later unconditional assignment overwrites whatever the guard resolved,
    so the config value is shadowed even though the guard looks correct.
    """
    found: List[str] = []
    guarded = False
    for statement in fn.body:
        if isinstance(statement, ast.If) and _is_none_guard(statement.test, param):
            guarded = True
            continue
        if guarded:
            found.extend(
                ast.unparse(value) for value in _assigned_values(statement, param)
            )
    return found


def _setdefault_shadows(fn: ast.FunctionDef | ast.AsyncFunctionDef, key: str) -> bool:
    """``mapping.setdefault(key, <literal>)`` re-introduces a hard-coded default."""
    for node in _scoped_nodes(fn):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "setdefault"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == key
        ):
            continue
        default = node.args[1] if len(node.args) > 1 else None
        if default is None:
            continue
        if isinstance(default, ast.Name) and default.id == key:
            continue
        if _key_arguments(default) and not _literal_fallback(default, key):
            continue
        return True
    return False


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
    if fn.args.kwarg is not None:
        violations.append("**kwargs hides config-backed parameters")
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
        for expression in _shadowing_use_sites(fn, key):
            violations.append(f"{key}: or-chain {expression} shadows config")
        for expression in _reassigned_outside_guard(fn, key):
            violations.append(f"{key}: reassigned outside the None guard: {expression}")
        if _setdefault_shadows(fn, key):
            violations.append(f"{key}: setdefault literal shadows config")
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


# Shadowing shapes that still mention the key, so a detector that only looks
# for the key string would accept them.  Each one can silently replace the
# configured value.
_SHADOWING_SHAPES = {
    "get-with-literal-default": """
def setup(heartbeat_interval_ms=None):
    tuning = _websocket_tuning()
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = tuning.get("heartbeat_interval_ms", 45000)
""",
    "or-chain": """
def setup(heartbeat_interval_ms=None):
    tuning = _websocket_tuning()
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = tuning.get("heartbeat_interval_ms") or 45000
""",
    "second-assignment": """
def setup(heartbeat_interval_ms=None):
    tuning = _websocket_tuning()
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _tuning_value(tuning, "heartbeat_interval_ms")
        heartbeat_interval_ms = heartbeat_interval_ms or 45000
""",
    "literal-map-subscript": """
def setup(heartbeat_interval_ms=None):
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _SETUP_TUNING_DEFAULTS["heartbeat_interval_ms"]
""",
    "walrus-or-chain": """
def setup(heartbeat_interval_ms=None):
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _cfg().get("heartbeat_interval_ms") or 45000
""",
    "call-site-or-chain": """
def setup(heartbeat_interval_ms=None):
    tuning = _websocket_tuning()
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _tuning_value(tuning, "heartbeat_interval_ms")
    SessionManager(heartbeat_interval_ms=heartbeat_interval_ms or 45000)
""",
    "setdefault-literal": """
def setup(heartbeat_interval_ms=None):
    kwargs = {}
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _tuning_value(_websocket_tuning(), "heartbeat_interval_ms")
    kwargs.setdefault("heartbeat_interval_ms", 45000)
""",
    "overwrite-after-guard": """
def setup(heartbeat_interval_ms=None):
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _tuning_value(_websocket_tuning(), "heartbeat_interval_ms")
    heartbeat_interval_ms = 45000
""",
}


@pytest.mark.parametrize("source", _SHADOWING_SHAPES.values(), ids=_SHADOWING_SHAPES)
def test_guard_flags_shadowing_shape_variants(source: str):
    violations = _shadowing_violations(
        source, "setup", "websocket", ("heartbeat_interval_ms",)
    )
    assert any(
        violation.startswith("heartbeat_interval_ms:") for violation in violations
    ), violations


def test_guard_does_not_credit_a_guard_in_a_nested_helper():
    source = """
def setup(heartbeat_interval_ms=None):
    def _apply():
        if heartbeat_interval_ms is None:
            return _tuning_value(_websocket_tuning(), "heartbeat_interval_ms")
    heartbeat_interval_ms = 45000
"""
    violations = _shadowing_violations(
        source, "setup", "websocket", ("heartbeat_interval_ms",)
    )
    assert any(
        violation == "heartbeat_interval_ms: never resolved from config when omitted"
        for violation in violations
    ), violations


def test_guard_flags_a_var_keyword_parameter():
    source = "def setup(**kwargs):\n    pass\n"
    violations = _shadowing_violations(
        source, "setup", "websocket", ("heartbeat_interval_ms",)
    )
    assert "**kwargs hides config-backed parameters" in violations


def test_guard_accepts_get_without_a_default():
    source = """
def setup(heartbeat_interval_ms=None):
    tuning = _websocket_tuning()
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = tuning.get("heartbeat_interval_ms")
"""
    assert (
        _shadowing_violations(source, "setup", "websocket", ("heartbeat_interval_ms",))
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


def _assert_forwarding_chain(
    *,
    service_method: Any,
    manager_method: Any,
    wrapper: Any,
    manager_callee: str,
    wrapper_callee: str,
) -> None:
    """Every field accepted downstream must survive the whole wrapper chain."""
    service_fields = _signature_parameter_names(service_method)
    manager_fields = _signature_parameter_names(manager_method)
    wrapper_fields = _signature_parameter_names(wrapper)

    assert set(service_fields) <= set(manager_fields), (
        f"{manager_method.__qualname__} dropped service fields: "
        f"{sorted(set(service_fields) - set(manager_fields))}"
    )
    assert set(manager_fields) <= set(wrapper_fields), (
        f"{wrapper.__module__}.{wrapper.__name__} dropped manager fields: "
        f"{sorted(set(manager_fields) - set(wrapper_fields))}"
    )

    manager_path, manager_source = _repo_source(manager_method)
    assert not _forwarding_gaps(
        manager_source, manager_method.__name__, manager_callee, service_fields
    ), f"{manager_path} does not forward every settings field"

    wrapper_path, wrapper_source = _repo_source(wrapper)
    assert not _forwarding_gaps(
        wrapper_source, wrapper.__name__, wrapper_callee, manager_fields
    ), f"{wrapper_path} does not forward every settings field"


def test_message_settings_wrapper_chain_forwards_every_field():
    """The service -> manager -> module wrapper chain must stay complete."""
    from src.core import messaging
    from src.core.messaging.manager import MessagingManager
    from src.core.messaging.services.user_settings import UserSettingsService

    _assert_forwarding_chain(
        service_method=UserSettingsService.update_message_settings,
        manager_method=MessagingManager.update_user_message_settings,
        wrapper=messaging.update_user_message_settings,
        manager_callee="update_message_settings",
        wrapper_callee="update_user_message_settings",
    )


def test_message_filter_settings_wrapper_chain_forwards_every_field():
    """The filter-settings chain must forward ``filter_action`` too."""
    from src.core import messaging
    from src.core.messaging.manager import MessagingManager
    from src.core.messaging.services.content_filter import ContentFilterService

    _assert_forwarding_chain(
        service_method=ContentFilterService.update_filter_settings,
        manager_method=MessagingManager.update_user_filter_settings,
        wrapper=messaging.update_user_filter_settings,
        manager_callee="update_filter_settings",
        wrapper_callee="update_user_filter_settings",
    )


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


_PRE_FIX_FILTER_MANAGER_FORWARD = """
class MessagingManager:
    def update_user_filter_settings(self, user_id, profanity_filter=None):
        return self._content_filter_svc.update_filter_settings(
            user_id,
            profanity_filter,
        )
"""


def test_forwarding_guard_flags_the_historical_filter_omission():
    gaps = _forwarding_gaps(
        _PRE_FIX_FILTER_MANAGER_FORWARD,
        "update_user_filter_settings",
        "update_filter_settings",
        ["user_id", "profanity_filter", "filter_action"],
    )
    assert gaps == ["missing filter_action"]


# ---------------------------------------------------------------------------
# Declared IP access-control lists must be consumed by runtime source
# ---------------------------------------------------------------------------

#: Leaf names that denote IP allow / deny / trust lists. A list declared under
#: one of these names is an access-control decision, so some runtime module
#: must reference it: a key that only exists in ``config_defaults`` is a
#: control that silently does nothing. ``admin_ui.blocked_ips`` was documented
#: in docs/admin/security.md as a working block list while no code read it.
_IP_LIST_KEYS = (
    "allowed_hosts",
    "allowed_ips",
    "blocked_ips",
    "denied_ips",
    "trusted_proxies",
)


def _declared_ip_lists(document: Mapping[str, Any]) -> Dict[str, Any]:
    """Every declared IP-list leaf, keyed by its dotted config path."""
    found: Dict[str, Any] = {}

    def walk(node: Mapping[str, Any], prefix: str) -> None:
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                walk(value, path)
            elif key in _IP_LIST_KEYS:
                found[path] = value

    walk(document, "")
    return found


def _runtime_source_texts() -> Dict[str, str]:
    """Runtime Python sources: no tests, no config defaults themselves."""
    sources: Dict[str, str] = {}
    for path in sorted((REPO_ROOT / "src").rglob("*.py")):
        relative = path.relative_to(REPO_ROOT).as_posix()
        if "/tests/" in relative or path.name.startswith("config_defaults"):
            continue
        sources[relative] = path.read_text(encoding="utf-8")
    return sources


def _consumed_key_literals(sources: Mapping[str, str]) -> Set[str]:
    """String keys handed to calls anywhere in the runtime sources.

    Using call arguments (not raw substrings) keeps comments and prose from
    counting as consumption: a key mentioned only in a docstring is still dead.
    """
    consumed: Set[str] = set()
    for source in sources.values():
        consumed |= _key_arguments(ast.parse(source))
    return consumed


def _unconsumed_ip_lists(
    document: Mapping[str, Any], sources: Mapping[str, str]
) -> List[str]:
    consumed = _consumed_key_literals(sources)
    return [
        path
        for path in sorted(_declared_ip_lists(document))
        if path.rsplit(".", 1)[-1] not in consumed
    ]


def test_every_declared_ip_access_list_is_consumed():
    """No IP allow/deny/trust list may exist in the defaults unread."""
    unconsumed = _unconsumed_ip_lists(
        get_default_config(version="static-guard"), _runtime_source_texts()
    )
    assert not unconsumed, (
        "declared IP access-control lists that no runtime source reads: "
        f"{unconsumed}"
    )


def test_admin_blocked_ips_is_consumed_by_the_perimeter_middleware():
    """The documented block list is enforced where the runtime blacklist is."""
    source = (REPO_ROOT / "src/api/middleware/ip_blocking.py").read_text(
        encoding="utf-8"
    )
    assert "blocked_ips" in _key_arguments(ast.parse(source))


_PRE_FIX_IP_LISTS = {"admin_ui": {"blocked_ips": []}}
_PRE_FIX_SOURCE = {"src/api/app.py": "config = get_api_config()"}


def test_ip_list_guard_flags_the_historical_unread_blocklist():
    """Non-vacuity: the pre-fix shape (declared, never read) must be flagged."""
    assert _unconsumed_ip_lists(_PRE_FIX_IP_LISTS, _PRE_FIX_SOURCE) == [
        "admin_ui.blocked_ips"
    ]


def test_ip_list_guard_accepts_a_consumed_blocklist():
    source = {
        "src/api/middleware/ip_blocking.py": 'entries = cfg.get("blocked_ips", [])'
    }
    assert _unconsumed_ip_lists(_PRE_FIX_IP_LISTS, source) == []
