"""PERF: importing the docs renderer must not import ``mistune``.

``src/api/routes/docs/renderer.py`` is imported during API startup (the docs
router builds at boot), but mistune is only needed when a page is actually
rendered. The module probes for the package with ``find_spec`` and resolves it
on first use through PEP 562 module ``__getattr__``, so the existing
``renderer.mistune`` reads and patches keep working.

A child interpreter is required for the isolation assertion: this pytest
process may already have imported mistune through another test, so its
``sys.modules`` cannot prove what a bare renderer import does.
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
from src.api.routes.docs import renderer
assert renderer.MISTUNE_AVAILABLE, "mistune must be installed for the docs tests"
assert "mistune" not in sys.modules, "importing the docs renderer pulled in mistune"
html = renderer.markdown_to_html(
    "| a | b |\\n|---|---|\\n| 1 | 2 |\\n", "T", renderer.DocsConfig()
)
assert "mistune" in sys.modules, "first render must import mistune"
assert "<table" in html, html
print("MISTUNE_LAZY")
"""


def test_importing_docs_renderer_does_not_import_mistune():
    """Importing the renderer stays free of the mistune library."""
    code = _CHILD.format(root=str(PROJECT_ROOT), src=str(PROJECT_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    assert "MISTUNE_LAZY" in result.stdout


def test_first_use_import_keeps_patched_symbols(monkeypatch):
    """The lazy loader never replaces an already-bound attribute."""
    from src.api.routes.docs import renderer

    renderer.mistune  # force the lazy import in this process
    sentinel = object()
    monkeypatch.setattr(renderer, "mistune", sentinel)

    assert renderer._ensure_mistune() is sentinel
