"""PERF: importing media image processing / reaction emojis must not import PIL.

``src/core/media/processing/images.py`` and
``src/core/reactions/manager/emojis.py`` are imported during API startup, but
Pillow is only needed when an image is actually processed or a custom emoji is
created. Both modules resolve Pillow on first use and expose the historical
module attributes (``images.TAGS``, ``emojis.Image``) through PEP 562 module
``__getattr__``, so existing reads and patches keep working.

A child interpreter is required for the isolation assertion: this pytest
process may already have imported PIL through another test, so its
``sys.modules`` cannot prove what a bare import of these modules does.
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
from src.core.media.processing import images
from src.core.reactions.manager import emojis
assert "PIL" not in sys.modules, "importing media/reactions pulled in PIL"
assert images.TAGS is not None
assert "PIL.ExifTags" in sys.modules, "first EXIF lookup must import Pillow"
assert emojis.Image is not None
assert "PIL.Image" in sys.modules, "first emoji image use must import Pillow"
print("PIL_LAZY")
"""


def test_importing_media_and_emojis_does_not_import_pil():
    """Importing both modules stays free of Pillow until first use."""
    code = _CHILD.format(root=str(PROJECT_ROOT), src=str(PROJECT_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    assert "PIL_LAZY" in result.stdout


def test_lazy_loaders_never_replace_patched_symbols(monkeypatch):
    """A value bound by a test (or caller) wins over the lazy import."""
    from src.core.media.processing import images
    from src.core.reactions.manager import emojis

    images.TAGS  # force the lazy import in this process
    emojis.Image

    tags_sentinel = object()
    image_sentinel = object()
    monkeypatch.setattr(images, "TAGS", tags_sentinel)
    monkeypatch.setattr(emojis, "Image", image_sentinel)

    assert images._exif_tags() is tags_sentinel
    assert emojis._pillow_image() is image_sentinel
