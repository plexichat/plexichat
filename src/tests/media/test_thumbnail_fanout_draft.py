"""Thumbnail fan-out must decode the source at the largest requested scale."""

import io

import pytest


def _jpeg(width: int = 800, height: int = 600):
    Image = pytest.importorskip("PIL.Image")
    img = Image.effect_noise((width, height), 100).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return buf.getvalue(), (width, height)


@pytest.mark.media
def test_create_thumbnails_drafts_before_copying(monkeypatch):
    """``create_thumbnails`` must not force a full-resolution decode.

    It copied the still-lazy source once per size. ``Image.copy()`` loads the
    image, so by the time ``thumbnail()`` ran it could no longer ask the JPEG
    decoder for a reduced-size decode (``draft``) and every upload decoded the
    full frame before shrinking it to 64-512 px. Drafting once, up front,
    keeps the decode proportional to the largest thumbnail actually
    requested.
    """
    from PIL import ImageFile

    from src.core.media.processing.images import ImageProcessor

    data, (width, height) = _jpeg()

    decoded_sizes = []
    original_load = ImageFile.ImageFile.load

    def recording_load(self):
        decoded_sizes.append(tuple(self.size))
        return original_load(self)

    monkeypatch.setattr(ImageFile.ImageFile, "load", recording_load)

    results = ImageProcessor().create_thumbnails(data, sizes=[64, 128])

    assert set(results) == {64, 128}
    assert decoded_sizes, "expected the source to be decoded"
    assert max(max(size) for size in decoded_sizes) < max(width, height), (
        "thumbnail fan-out decoded the source at full resolution: "
        f"{decoded_sizes[:4]}"
    )
