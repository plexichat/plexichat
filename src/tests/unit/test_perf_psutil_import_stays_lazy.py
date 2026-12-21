"""PERF: importing the admin system-metrics module must not import ``psutil``.

``src/core/admin/system.py`` is imported during API startup (the admin
package builds at boot), but ``psutil`` is only needed when an operator
actually reads system metrics. The module probes for the package with
``find_spec`` and loads it on first use, the same way qrcode and webauthn are
deferred.

A child interpreter is required for the isolation assertion: this pytest
process may already have imported ``psutil`` through another test, so its
``sys.modules`` cannot prove what a bare ``import src.core.admin.system`` does.
"""

import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.unit

_CHILD = """
import os
import sys
import tempfile
sys.path[:0] = [{root!r}, {src!r}]
import utils.config as config
import utils.logger as logger
_tmp = tempfile.mkdtemp()
logger.setup(log_dir=_tmp, level="ERROR", zip_logs=False)
config.setup(config_path=os.path.join(_tmp, "config.yaml"), default_config={{}})
import src.core.admin.system as system
assert "psutil" not in sys.modules, "importing admin.system pulled in psutil"
metrics = system.get_system_metrics()
assert set(metrics) == {{
    "cpu_percent", "memory_percent", "memory_used_mb", "memory_total_mb",
    "disk_percent", "process_memory_mb", "thread_count", "uptime_seconds",
}}, metrics
if system.PSUTIL_AVAILABLE:
    assert "psutil" in sys.modules, "first metrics read must import psutil"
    assert system.psutil is not None
print("PSUTIL_LAZY")
"""


def test_importing_admin_system_does_not_import_psutil():
    """``import src.core.admin.system`` stays free of the psutil library."""
    code = _CHILD.format(root=str(PROJECT_ROOT), src=str(PROJECT_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    assert "PSUTIL_LAZY" in result.stdout


def test_first_use_import_keeps_patched_symbols(monkeypatch):
    """The one-shot loader fills placeholders only; patched fakes survive."""
    from src.core.admin import system

    sentinel = object()
    monkeypatch.setattr(system, "psutil", sentinel)
    monkeypatch.setattr(system, "_psutil_loaded", False)

    system._ensure_psutil()

    assert system.psutil is sentinel
