"""Keep the performance guards opt-in and separately runnable in CI.

The main suite deselects ``performance`` in ``pyproject.toml``; these tests are
marked with it so a normal run never pays their cost.  This module asserts the
wiring stays that way: the marker is registered, ``--strict-markers`` is on,
the default ``-m`` expression still excludes ``performance``, and every
``test_perf_guard_*.py`` file keeps the marker so none of them silently leak
into the default run.

Run the guards explicitly with:

    pytest -m performance -n 0 src/tests/unit/test_perf_guard_*.py

Run with: pytest -m performance -n 0 src/tests/unit/test_perf_guard_marker_config.py
"""

from pathlib import Path
import re

import pytest

pytestmark = pytest.mark.performance

_REPO_ROOT = Path(__file__).resolve().parents[3]
_PYPROJECT = _REPO_ROOT / "pyproject.toml"
_GUARD_DIR = Path(__file__).resolve().parent


def _ini_text():
    assert _PYPROJECT.is_file(), f"missing pyproject.toml at {_PYPROJECT}"
    return _PYPROJECT.read_text(encoding="utf-8")


def test_performance_marker_is_registered(pytestconfig):
    """The marker these guards rely on must be known to pytest."""
    registered = [
        line.split(":", 1)[0].strip() for line in pytestconfig.getini("markers")
    ]
    assert "performance" in registered, "the performance marker is not registered"


def test_strict_markers_enabled():
    text = _ini_text()
    assert "--strict-markers" in text, "pytest must reject unregistered markers"


def test_default_run_deselects_performance():
    """A plain pytest run must not execute the performance guards."""
    text = _ini_text()
    match = re.search(r'"-m"\s*,\s*"([^"]*)"', text)
    assert match, "no default -m deselection expression found in addopts"
    assert "not performance" in match.group(1), (
        "the default -m expression no longer excludes performance tests"
    )


def test_every_perf_guard_file_is_marked():
    """None of these guards may accidentally join the default suite."""
    guard_files = sorted(_GUARD_DIR.glob("test_perf_guard_*.py"))
    # Non-vacuity guard: an empty glob would make the loop below a no-op and
    # this test would pass without checking a single guard file.
    assert guard_files, f"no perf guard files found under {_GUARD_DIR}"
    offenders = []
    for path in guard_files:
        if "pytest.mark.performance" not in path.read_text(encoding="utf-8"):
            offenders.append(path.name)
    assert not offenders, f"unmarked perf guard files: {offenders}"
