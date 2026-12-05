"""PERF: importing artifact exports must not drag in ``reportlab``.

``src/api/routes/artifacts_export.py`` is imported at application startup
(``routes/__init__`` registers the artifacts router, which re-exports these
helpers) and by non-PDF callers such as the admin-notes HTML sanitizer.
Its only reportlab uses are inside the PDF-only renderers
(``_pdf_wrap`` / ``_pdf_draw_lines`` / ``_artifact_export_pdf``), yet the
module used to import reportlab at top level, so every startup -- and every
plain HTML/text sanitize -- paid that heavy import for a rare-path feature.

The fix defers each reportlab import into the PDF function that needs it.
This test runs in a fresh child interpreter (the pytest process has the
whole tree and config already loaded, so it cannot observe a clean import)
and pins both halves: importing the module and calling the non-PDF
sanitizer leave ``reportlab`` unloaded, while a PDF export still renders
and loads it on demand.
"""

import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

PROJECT_ROOT = Path(__file__).resolve().parents[3]

_CHILD = """
import os
import sys
import tempfile
from types import SimpleNamespace

root = sys.argv[1]
for path in (
    root,
    os.path.join(root, "src"),
    os.path.join(root, "src", "utils"),
    os.path.join(root, "src", "utils", "common_utils"),
):
    if path not in sys.path:
        sys.path.insert(0, path)

import utils.config as config

config.setup(
    config_path=os.path.join(tempfile.mkdtemp(), "config.yaml"),
    default_config={},
)


def _reportlab_loaded():
    return any(
        name == "reportlab" or name.startswith("reportlab.")
        for name in sys.modules
    )


from src.api.routes import artifacts_export as ae

print("IMPORT_REPORTLAB=%s" % _reportlab_loaded())

sanitized = ae.sanitize_rich_html("<p>hello</p><script>evil()</script>")
print("SANITIZE_OK=%s" % ("hello" in sanitized and "evil" not in sanitized))
print("AFTER_SANITIZE_REPORTLAB=%s" % _reportlab_loaded())

pdf = ae._artifact_export_pdf(
    SimpleNamespace(title="Lazy PDF"), "Hello from the lazy renderer."
)
print("PDF_PREFIX_OK=%s" % (pdf[:4] == b"%PDF"))
print("AFTER_PDF_REPORTLAB=%s" % _reportlab_loaded())
"""


def _markers(output: str) -> dict:
    found = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.isupper():
            found[key] = value.strip()
    return found


def test_artifacts_export_imports_without_reportlab_until_pdf():
    result = subprocess.run(
        [sys.executable, "-c", _CHILD, str(PROJECT_ROOT)],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    markers = _markers(result.stdout)
    assert markers["IMPORT_REPORTLAB"] == "False"
    assert markers["SANITIZE_OK"] == "True"
    assert markers["AFTER_SANITIZE_REPORTLAB"] == "False"
    assert markers["PDF_PREFIX_OK"] == "True"
    assert markers["AFTER_PDF_REPORTLAB"] == "True"
