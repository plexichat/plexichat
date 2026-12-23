"""Thumbnail fan-out must decode the source at the largest requested scale."""

import hashlib
import io

import pytest


def _jpeg(width: int = 800, height: int = 600):
    Image = pytest.importorskip("PIL.Image")
    img = Image.effect_noise((width, height), 100).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return buf.getvalue(), (width, height)


def _png(width: int = 640, height: int = 480):
    """A deterministic RGB PNG larger than every requested thumbnail size."""
    Image = pytest.importorskip("PIL.Image")
    red = Image.linear_gradient("L").resize((width, height))
    green = Image.linear_gradient("L").rotate(90, expand=True).resize((width, height))
    blue = Image.radial_gradient("L").resize((width, height))
    img = Image.merge("RGB", (red, green, blue))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _sha(value) -> str:
    return hashlib.sha256(value[0]).hexdigest()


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
        f"thumbnail fan-out decoded the source at full resolution: {decoded_sizes[:4]}"
    )


@pytest.mark.media
def test_create_thumbnails_does_not_copy_the_source_once_per_size(monkeypatch):
    """The fan-out must share one decoded source, not duplicate it per size.

    ``thumbnail()`` rebinds ``self.im`` to its result; it never mutates the
    buffer it reads, so the old per-size ``Image.copy()`` was a full-frame
    memcpy (72 MB per variant for a 24 MP PNG) discarded immediately after.
    This counts copies of the source frame: pre-fix there is one per requested
    size, post-fix none.
    """
    from PIL import Image

    from src.core.media.processing.images import ImageProcessor

    data = _png()
    with Image.open(io.BytesIO(data)) as probe:
        source_size = probe.size

    copies = []
    original_copy = Image.Image.copy

    def recording_copy(self):
        copies.append(tuple(self.size))
        return original_copy(self)

    monkeypatch.setattr(Image.Image, "copy", recording_copy)

    results = ImageProcessor().create_thumbnails(data, sizes=[64, 128, 256])

    assert set(results) == {64, 128, 256}
    assert [size for size in copies if size == source_size] == [], (
        f"fan-out copied the decoded source per size: {copies}"
    )


@pytest.mark.media
@pytest.mark.parametrize("output_format", ["JPEG", "PNG", "WEBP"])
@pytest.mark.parametrize("order", ["ascending", "descending"])
def test_shared_source_fanout_matches_single_size_runs(output_format, order):
    """Every variant keeps the exact bytes an isolated run produces.

    A shared source is only safe if thumbnailing one size cannot perturb the
    pixels a later size reads. Each size is therefore also generated alone,
    from a fresh processor, and the two SHA-256 digests must agree -- in both
    size orders, so a one-way corruption cannot hide.
    """
    from src.core.media.processing.images import ImageProcessor

    data = _png()
    sizes = [64, 128, 256, 512]
    requested = sizes if order == "ascending" else list(reversed(sizes))

    batched = ImageProcessor().create_thumbnails(data, requested, output_format)

    for size in sizes:
        single = ImageProcessor().create_thumbnails(data, [size], output_format)
        assert set(single) == {size}
        assert _sha(batched[size]) == _sha(single[size]), (
            f"{output_format} variant {size} changed when generated in a fan-out"
        )


@pytest.mark.media
def test_shared_source_fanout_variant_bytes_are_pinned():
    """Pin the exact variant bytes of one deterministic source (JPEG output).

    These digests were produced by the per-size pipeline before the fan-out
    shared its source buffer; any change to the encoded variants fails here.
    """
    from src.core.media.processing.images import ImageProcessor

    results = ImageProcessor().create_thumbnails(_png(), [64, 128, 256, 512])

    assert {size: _sha(value) for size, value in results.items()} == {
        64: "0c749ae68a65d62abdedc1a5742c8f17901417781a7faf8b944c1962756914f6",
        128: "0e88e0f6619ef2f8c3886257968b075f6ccc0e909e1ab6e8f477d4c0f4ae94fe",
        256: "42c3facfddded4920ddb761c0cbace631b8b8d8449b645dd3c7a2da56c8557e2",
        512: "ccc8fba0e3b77a2a8221de6343b7abe623a2a51d11e98e3fbcff79328b93f970",
    }
