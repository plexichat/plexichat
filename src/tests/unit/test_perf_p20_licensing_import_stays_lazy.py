"""PERF: importing ``utils`` must not pull in the application core.

``utils`` is imported by nearly every entry point -- CLI subcommands, the
migration tooling and the test suite -- so whatever its package initializer
imports is paid before any command runs. The licensing core used to import
``src.core.database.cache.request_local`` at module scope; importing that
submodule executes ``src/core/__init__.py``, which eagerly loads the database,
auth and settings packages. The cache helper is only needed when an admin
license document is actually parsed, so the import now lives inside
``parse_license_document_for_request``.

A child interpreter is required for the isolation assertion: the pytest
process has already imported the API tree, so its ``sys.modules`` cannot prove
what a bare ``import utils`` does.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.unit

_CHILD = """
import sys
sys.path[:0] = [{root!r}, {src!r}]
import utils
leaked = sorted(
    name for name in sys.modules
    if name == "src.core" or name.startswith("src.core.")
)
assert not leaked, f"importing utils pulled in the application core: {{leaked}}"
print("UTILS_IMPORT_ISOLATED")
"""


def test_importing_utils_does_not_load_the_application_core():
    """``import utils`` stays a utility-only import (no ``src.core``)."""
    code = _CHILD.format(root=str(PROJECT_ROOT), src=str(PROJECT_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "UTILS_IMPORT_ISOLATED" in result.stdout


def test_license_document_parse_still_memoizes_within_a_request(monkeypatch):
    """The lazy import keeps the per-request single-parse behaviour."""
    from src.core.database.cache.request_local import (
        clear_request_cache,
        request_cache_scope,
    )
    from src.utils.common_utils.utils.licensing import core as licensing_core

    payload = b'{"version": "1.0", "instance_id": "perf-p20"}'
    calls = []
    real_loads = json.loads

    def counting_loads(value, *args, **kwargs):
        calls.append(value)
        return real_loads(value, *args, **kwargs)

    monkeypatch.setattr(licensing_core.json, "loads", counting_loads)
    with request_cache_scope():
        clear_request_cache()
        first = licensing_core.parse_license_document_for_request(payload)
        second = licensing_core.parse_license_document_for_request(payload)

    assert first == second == real_loads(payload)
    # Pre-fix and post-fix contract: one derivation per request, not per call.
    assert len(calls) == 1
