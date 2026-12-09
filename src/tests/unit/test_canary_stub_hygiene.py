"""Meta-guard: canary stub imports must not shadow the real ``src`` tree.

Several security canaries load one real route module without the full app
import: they seed hand-built ``src`` / ``src.api`` / ``src.api.routes`` packages
into ``sys.modules`` so the module under test resolves through them. Pytest
imports every collected module before any test runs, so a stub left behind
shadows the real package for the rest of the worker -- ``from .avatars import
router`` inside ``create_api_router`` then raises ``cannot import name
'router' ... (unknown location)`` and every later test that builds the app
errors at setup.

A stub is identifiable by shape: it is a ``ModuleType`` with a ``__path__`` and
no ``__file__``. The real packages always carry ``__file__``.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parents[1]
_SEC255 = "test_avatar_icon_delete_error_no_internal_disclosure_sec255.py"
_SEC249 = "test_cors_media_origin_allowlist_sec249.py"
_SEC243 = "test_docs_html_response_nosniff_sec243.py"


def _is_stub(module) -> bool:
    # A namespace package also lacks ``__file__`` but carries a spec; only a
    # hand-built ``types.ModuleType`` has neither.
    return (
        module is not None
        and getattr(module, "__file__", None) is None
        and getattr(module, "__spec__", None) is None
    )


def _src_tree() -> dict[str, int]:
    return {
        name: id(module)
        for name, module in list(sys.modules.items())
        if name == "src" or name.startswith("src.")
    }


def test_no_stub_package_shadows_the_src_tree():
    offenders = sorted(
        name
        for name, module in list(sys.modules.items())
        if (name == "src" or name.startswith("src.")) and _is_stub(module)
    )
    assert offenders == [], (
        "hand-built stub packages left in sys.modules shadow the real tree for "
        f"every later test in this worker: {offenders}"
    )


@pytest.mark.parametrize(
    "canary",
    [
        (_TESTS / "security" / _SEC255),
        (_TESTS / "security" / _SEC249),
        (_TESTS / "unit" / _SEC243),
    ],
)
def test_canary_reimport_leaves_the_real_modules_in_place(canary):
    """Re-running a canary's module body must not replace a loaded package."""
    path = canary
    before = _src_tree()
    spec = importlib.util.spec_from_file_location(f"_canary_probe_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    after = _src_tree()

    replaced = sorted(
        name for name in before if name in after and before[name] != after[name]
    )
    assert replaced == [], f"{path.name} replaced {replaced} on re-import"
    assert not _is_stub(sys.modules.get("src.api")), (
        f"{path.name} left a stub src.api in sys.modules"
    )

    routes = sys.modules.get("src.api.routes.avatars.routes")
    if routes is not None:
        # The handler each later test patches must be the same module object.
        assert sys.modules["src.api.routes.avatars.routes"] is routes
