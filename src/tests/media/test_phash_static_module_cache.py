"""PERF: pHash must not resolve its static optional modules on every call.

``src.core.media.phash`` settles dependency availability once at module scope
(``find_spec`` for ``PIL``/``imagehash``), yet every hash computation and every
hamming-distance comparison re-ran ``importlib.import_module`` for the very
same ``"imagehash"`` / ``"PIL.Image"`` modules. Those calls sit on the image
upload and near-duplicate hot paths and resolve a process-lifetime value.

The fix memoises each successful resolution in a module-scope global, keeping
the lazy lookup (deployments without the optional packages still import this
module cleanly). This test patches ``importlib.import_module`` with a counting
wrapper and asserts one dispatch per module across many calls, pinning value
parity and the cached module identities. It fails before the fix (one dispatch
per call) and passes after, with no timing measurements.
"""

import importlib
import io

import pytest

Image = pytest.importorskip("PIL.Image")
imagehash = pytest.importorskip("imagehash")

from src.core.media import phash as phash_module  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.media]


def _png_bytes() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (16, 16), "red").save(buffer, format="PNG")
    return buffer.getvalue()


def test_hash_paths_resolve_static_modules_once(monkeypatch):
    data = _png_bytes()  # build bytes before patching importlib

    # Force a fresh resolution inside the measured window; monkeypatch restores
    # the original globals afterwards.
    monkeypatch.setattr(phash_module, "_imagehash_module", None)
    monkeypatch.setattr(phash_module, "_pil_image_module", None)

    real_import_module = importlib.import_module
    counts = {"imagehash": 0, "PIL.Image": 0}

    def counting_import(name, *args, **kwargs):
        if name in counts:
            counts[name] += 1
        return real_import_module(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", counting_import)

    hashes = [phash_module.compute_phash(data) for _ in range(3)]
    distances = [phash_module.hamming_distance(hashes[0], hashes[0]) for _ in range(3)]

    # Before the fix: imagehash resolved once per compute_phash (3) plus once
    # per hamming_distance (3), and PIL.Image once per _open_validated_image
    # (3). After the fix both are resolved exactly once and then reused.
    assert counts == {"imagehash": 1, "PIL.Image": 1}

    # Value parity: deterministic hash, no drift across the cached resolutions.
    assert hashes[0] is not None
    assert len(hashes[0]) == 16  # hash_size=8 -> 64 bits -> 16 hex chars
    assert hashes == [hashes[0]] * 3
    assert distances == [0, 0, 0]
    assert phash_module._imagehash_module is imagehash
    assert phash_module._pil_image_module is Image
