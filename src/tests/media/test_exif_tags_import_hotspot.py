"""PERF: image metadata extraction must not import PIL.ExifTags per EXIF tag.

``ImageProcessor.get_metadata`` is called once for every image upload
(``src/core/media/_upload.py``). When the upload carries EXIF metadata, the
hydration loop executed::

    for tag_id, value in raw_exif.items():
        from PIL.ExifTags import TAGS

for *every* tag. A normal photo carries dozens of EXIF tags, so a single
upload paid dozens of redundant import dispatches on an otherwise pure decode.
``TAGS`` is an immutable Pillow lookup table with no dependency on any project
module, so binding it at module scope is behavior-preserving and introduces no
circular-import surface.

The test patches ``builtins.__import__`` (the exact hook ``IMPORT_NAME`` calls)
and counts dispatches -- the deterministic technique used by the sibling
import-hotspot tests (mention fan-out, poll hydration). It fails before the fix
(one dispatch per EXIF tag) and passes after (zero), while pinning output
parity and proving a fresh module import stays cycle-free.
"""

import builtins
import importlib
import io
import sys

import pytest
from PIL import Image

from src.core.media.processing.images import ImageProcessor

pytestmark = [pytest.mark.unit, pytest.mark.media]

# Distinct, well-known EXIF tags so every iteration of the loop under test runs.
_EXIF_TAGS = {
    0x010E: "desc-value",  # ImageDescription
    0x010F: "make-value",  # Make
    0x0110: "model-value",  # Model
    0x0132: "2020:01:01 00:00:00",  # DateTime
}
_MODULE = "src.core.media.processing.images"


def _image_with_exif() -> bytes:
    img = Image.new("RGB", (8, 8), "white")
    exif = Image.Exif()
    for tag_id, value in _EXIF_TAGS.items():
        exif[tag_id] = value
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    return buf.getvalue()


def _count_exif_imports(data: bytes) -> int:
    real_import = builtins.__import__
    counter = {"n": 0}

    def counting_import(name, globals=None, locals=None, fromlist=(), level=0):
        # Count only the exact statement being hoisted:
        #   from PIL.ExifTags import TAGS
        # Other Pillow imports (PIL.Image, PIL.Exif) use different names and
        # are deliberately excluded.
        if name == "PIL.ExifTags" and "TAGS" in (fromlist or ()):
            counter["n"] += 1
        return real_import(name, globals, locals, fromlist, level)

    builtins.__import__ = counting_import
    try:
        ImageProcessor().get_metadata(data)
    finally:
        builtins.__import__ = real_import
    return counter["n"]


def test_exif_metadata_runs_no_imports_per_tag():
    data = _image_with_exif()
    # Warm up so first-time Pillow codec setup is not attributed to the
    # per-tag loop we measure.
    ImageProcessor().get_metadata(data)
    # Before the fix: len(_EXIF_TAGS) imports (one TAGS import per tag).
    # After: zero, independent of how many tags the image carries.
    assert _count_exif_imports(data) == 0


def test_exif_metadata_output_parity():
    meta = ImageProcessor().get_metadata(_image_with_exif())
    assert dict(meta.exif or {}) == {
        "ImageDescription": "desc-value",
        "Make": "make-value",
        "Model": "model-value",
        "DateTime": "2020:01:01 00:00:00",
    }


def test_exif_tags_import_has_no_circular_import_on_fresh_load():
    """Re-import the module from scratch to catch any cycle the hoist adds."""
    original = sys.modules.pop(_MODULE)
    try:
        reloaded = importlib.import_module(_MODULE)
        from PIL.ExifTags import TAGS as PIL_TAGS

        assert reloaded.TAGS is PIL_TAGS
        assert reloaded.ImageProcessor is not original.ImageProcessor
    finally:
        sys.modules[_MODULE] = original
