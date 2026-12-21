"""PERF: importing the QR route must not import the ``qrcode`` library.

``src/api/routes/qr.py`` is imported whenever the API router is built -- on
every process start -- but the QR image library (and its Pillow backend) is
only needed when someone actually requests a QR code. The module probes for
the package with ``find_spec`` and loads its symbols on first use, the same
way the passkey module defers ``webauthn``.

A child interpreter is required for the isolation assertion: this pytest
process may already have imported ``qrcode`` through another test, so its
``sys.modules`` cannot prove what a bare ``import src.api.routes.qr`` does.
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
import src.api.routes.qr as qr
assert "qrcode" not in sys.modules, "importing the QR route pulled in qrcode"
if qr.QRCODE_AVAILABLE:
    qr._ensure_qrcode_symbols()
    assert "qrcode" in sys.modules, "first QR generation must import qrcode"
    assert qr.qrcode is not None
print("QRCODE_LAZY")
"""


def test_importing_qr_route_does_not_import_qrcode():
    """``import src.api.routes.qr`` stays free of the qrcode library."""
    code = _CHILD.format(root=str(PROJECT_ROOT), src=str(PROJECT_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    assert "QRCODE_LAZY" in result.stdout


def test_first_use_import_keeps_patched_symbols(monkeypatch):
    """The one-shot loader fills placeholders only; patched fakes survive."""
    from src.api.routes import qr

    sentinel = object()
    monkeypatch.setattr(qr, "qrcode", sentinel)
    monkeypatch.setattr(qr, "_qrcode_symbols_loaded", False)

    qr._ensure_qrcode_symbols()

    assert qr.qrcode is sentinel
