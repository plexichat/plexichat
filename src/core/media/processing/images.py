"""
Image processing utilities using Pillow.

Security features:
- Maximum image dimensions to prevent decompression bombs
- Rate limiting integration for thumbnail generation
- Configurable limits via config
"""

import io
from typing import Optional, Tuple, List, Dict, Any

import utils.config as config
import utils.logger as logger

from .._result_cache import ResultCache, content_hash
from ..models import ImageMetadata, ThumbnailSize
from ..exceptions import ImageProcessingError

from src.core.avatars.manager.upload_guard import (
    DecompressionLimitError,
    check_image_decode_limits,
)

# Pillow is only needed when an image is actually processed, so it is not
# imported at module load. ``TAGS`` is an immutable Pillow lookup table used by
# ImageProcessor.get_metadata; it is resolved once on first use by
# ``_exif_tags`` below and stays readable as ``images.TAGS`` through the PEP 562
# ``__getattr__`` (tests compare it to ``PIL.ExifTags.TAGS`` by identity).


def _exif_tags():
    """Import Pillow's EXIF tag table once on first use."""
    tags = globals().get("TAGS")
    if tags is None:
        from PIL.ExifTags import TAGS as tags

        globals()["TAGS"] = tags
    return tags


def __getattr__(name: str):
    """Resolve ``TAGS`` lazily (PEP 562) instead of importing Pillow at load."""
    if name == "TAGS":
        return _exif_tags()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# Default security limits
DEFAULT_MAX_IMAGE_DIMENSION = 16384  # 16K pixels max width/height
DEFAULT_MAX_IMAGE_PIXELS = 178956970  # ~13400x13400 (Pillow's default MAX_IMAGE_PIXELS)
DEFAULT_MAX_THUMBNAIL_REQUESTS_PER_MINUTE = 60


def _get_image_config() -> dict:
    """Get image processing configuration."""
    try:
        media_config = config.get("media", {})
        return media_config.get("image_processing", {})
    except RuntimeError:
        return {}


def flatten_alpha_onto_white(img):
    """Flatten an image bound for JPEG onto an opaque white background.

    Shared by every re-encode entry point that targets a format without an
    alpha channel, so the mode rules live in exactly one place. The old
    inline composites only built the mask for ``RGBA`` (and upgraded ``P``
    images to ``RGBA``), so an ``LA`` (grayscale + alpha) or ``PA`` source
    fell through with no mask and its alpha channel was discarded -- a fully
    transparent black region embedded as solid black instead of the white
    background a viewer shows.

    Palette images (``P``) are converted first because JPEG cannot encode
    palette mode at all; a transparency index is preserved by routing
    through ``RGBA``. Remaining transparency (``RGBA``/``LA``/``PA``) is
    then composited onto white. Non-palette, opaque modes (``L``, ``RGB``,
    ``CMYK``) are returned unchanged.

    Returns:
        The image, composited onto white when it carried transparency.
    """
    from PIL import Image

    if img.mode == "P":
        img = img.convert("RGBA" if "transparency" in img.info else "RGB")
    if img.mode in ("RGBA", "LA", "PA"):
        rgba = img.convert("RGBA")
        background = Image.new("RGB", img.size, (255, 255, 255))
        background.paste(rgba, mask=rgba.split()[-1])
        return background
    return img


def _shared_source_view(source):
    """Return a ``thumbnail``-able view that shares ``source``'s pixels.

    ``Image.thumbnail`` never mutates the buffer it reads: it rebinds
    ``self.im`` to a reduced/resized result. A view over the decoded source
    is therefore enough isolation for the thumbnail fan-out, while a real
    ``copy()`` duplicates the whole decoded frame once per requested size
    only to discard it. Falls back to the copying behaviour if this Pillow
    ever lacks ``_new``.
    """
    try:
        return source._new(source.im)
    except Exception:
        return source.copy()


class ImageProcessor:
    """Image processing using Pillow with security limits."""

    SUPPORTED_FORMATS = {
        "image/jpeg": "JPEG",
        "image/png": "PNG",
        "image/gif": "GIF",
        "image/webp": "WEBP",
        "image/bmp": "BMP",
        "image/tiff": "TIFF",
    }

    FORMAT_EXTENSIONS = {
        "JPEG": ".jpg",
        "PNG": ".png",
        "GIF": ".gif",
        "WEBP": ".webp",
        "BMP": ".bmp",
        "TIFF": ".tiff",
    }

    def __init__(
        self,
        quality: int = 85,
        optimize: bool = True,
        max_dimension: Optional[int] = None,
        max_pixels: Optional[int] = None,
    ):
        """
        Initialize image processor.

        Args:
            quality: JPEG/WebP quality (1-100)
            optimize: Enable optimization for output
            max_dimension: Maximum width/height in pixels (DoS protection)
            max_pixels: Maximum total pixels (decompression bomb protection)
        """
        self._quality = quality
        self._optimize = optimize

        # Thumbnails are pure functions of (content hash, size, format,
        # quality). Memoize them so repeated requests for the same upload do
        # not pay for another Pillow decode + encode; both the retained bytes
        # and the number of concurrent computations are bounded.
        self._thumbnail_cache = ResultCache(
            maxsize=128,
            max_bytes=32 * 1024 * 1024,
            sizer=lambda value: max(1, len(value[0])) if value else 1,
            max_inflight=4,
        )

        # Load security limits from config
        img_config = _get_image_config()
        self._max_dimension = max_dimension or img_config.get(
            "max_dimension", DEFAULT_MAX_IMAGE_DIMENSION
        )
        self._max_pixels = max_pixels or img_config.get(
            "max_pixels", DEFAULT_MAX_IMAGE_PIXELS
        )

        try:
            from PIL import Image

            self._Image = Image
            # Set Pillow's decompression bomb limit
            Image.MAX_IMAGE_PIXELS = self._max_pixels
        except ImportError:
            raise ImageProcessingError(
                "Pillow is required for image processing. Install with: pip install Pillow",
                "init",
            )

    def _validate_image_dimensions(self, img, compressed_bytes: int = 0) -> None:
        """
        Validate image dimensions are within safe limits.

        Raises:
            ImageProcessingError: If image exceeds dimension limits
        """
        if img.width > self._max_dimension or img.height > self._max_dimension:
            raise ImageProcessingError(
                f"Image dimensions ({img.width}x{img.height}) exceed maximum "
                f"allowed ({self._max_dimension}x{self._max_dimension})",
                "validation",
            )

        total_pixels = img.width * img.height
        if total_pixels > self._max_pixels:
            raise ImageProcessingError(
                f"Image has too many pixels ({total_pixels:,}) - maximum is {self._max_pixels:,}",
                "validation",
            )

        try:
            frames = max(1, int(getattr(img, "n_frames", 1) or 1))
        except (TypeError, ValueError):
            frames = 1
        try:
            check_image_decode_limits(
                compressed_bytes, img.width, img.height, frames=frames
            )
        except DecompressionLimitError as exc:
            raise ImageProcessingError(
                f"Image exceeds the decoded-size budget: {exc}", "validation"
            ) from exc

    def _open_validated(self, image_data: bytes):
        """
        Open an image and enforce the dimension security limit.

        Security: every decode entry point must run this before touching
        pixels, so the decompression-bomb guard cannot be skipped by one
        method drifting from the others.
        """
        img = self._Image.open(io.BytesIO(image_data))
        self._validate_image_dimensions(img, len(image_data))
        return img

    def _prepare_for_jpeg(self, img):
        """Flatten an image bound for JPEG onto an opaque white background.

        Delegates to :func:`flatten_alpha_onto_white` so this entry point and
        the compressor share one implementation of the mode rules.

        JPEG has neither a palette mode nor an alpha channel, so a source
        carrying transparency must be composited or the alpha channel is
        silently dropped on re-encode. Palette images (``P``) are converted
        first because JPEG cannot encode palette mode at all; a transparency
        index is preserved by routing through ``RGBA``. Remaining
        transparency (``RGBA``/``LA``/``PA``) is then composited onto white.
        Non-palette, opaque modes (``L``, ``RGB``, ``CMYK``) are returned
        unchanged.
        """
        return flatten_alpha_onto_white(img)

    def get_metadata(self, image_data: bytes) -> ImageMetadata:
        """
        Extract metadata from image.

        Args:
            image_data: Raw image bytes

        Returns:
            ImageMetadata object
        """
        try:
            img = self._Image.open(io.BytesIO(image_data))

            # Security: Validate dimensions before processing
            self._validate_image_dimensions(img, len(image_data))

            has_alpha = img.mode in ("RGBA", "LA", "PA") or (
                img.mode == "P" and "transparency" in img.info
            )

            animated = getattr(img, "is_animated", False)
            frame_count = getattr(img, "n_frames", 1)

            exif_data = None
            if hasattr(img, "_getexif"):
                raw_exif = getattr(img, "_getexif")()
                if raw_exif:
                    exif_data = {}
                    tags = _exif_tags()
                    for tag_id, value in raw_exif.items():
                        try:
                            tag = tags.get(tag_id, tag_id)
                            if isinstance(value, bytes):
                                continue
                            exif_data[tag] = value
                        except (KeyError, TypeError, ValueError) as exif_error:
                            # One unreadable EXIF tag must not fail the whole upload.
                            logger.debug(f"skipping unreadable EXIF tag: {exif_error}")

            return ImageMetadata(
                width=img.width,
                height=img.height,
                format=img.format or "UNKNOWN",
                mode=img.mode,
                has_alpha=has_alpha,
                animated=animated,
                frame_count=frame_count,
                exif=exif_data,
            )
        except Exception as e:
            logger.error(f"Failed to extract image metadata: {e}")
            raise ImageProcessingError(f"Failed to extract metadata: {e}", "metadata")

    def _thumbnail_key(
        self,
        digest: str,
        size: int,
        output_format: str,
        maintain_aspect: bool = True,
    ) -> tuple:
        """Cache key: content hash plus every option that changes the bytes."""
        return (
            "thumbnail",
            digest,
            int(size),
            str(output_format).upper(),
            bool(maintain_aspect),
            self._quality,
            self._optimize,
        )

    def _encode_thumbnail(self, img, output_format: str):
        output = io.BytesIO()
        save_kwargs: Dict[str, Any] = {"format": output_format}
        if output_format in ("JPEG", "WEBP"):
            save_kwargs["quality"] = self._quality
        if self._optimize and output_format in ("JPEG", "PNG"):
            save_kwargs["optimize"] = True
        img.save(output, **save_kwargs)
        return output.getvalue(), img.width, img.height

    def create_thumbnail(
        self,
        image_data: bytes,
        size: int,
        output_format: str = "JPEG",
        maintain_aspect: bool = True,
    ) -> Tuple[bytes, int, int]:
        """
        Create a thumbnail of the specified size.

        Args:
            image_data: Raw image bytes
            size: Maximum dimension (width or height)
            output_format: Output format (JPEG, PNG, WEBP)
            maintain_aspect: Maintain aspect ratio

        Returns:
            Tuple of (thumbnail bytes, width, height)
        """
        key = self._thumbnail_key(
            content_hash(image_data), size, output_format, maintain_aspect
        )

        def compute() -> Tuple[bytes, int, int]:
            try:
                img = self._Image.open(io.BytesIO(image_data))

                # Security: Validate dimensions before processing
                self._validate_image_dimensions(img, len(image_data))

                if img.mode == "P" and "transparency" in img.info:
                    img = img.convert("RGBA")

                if maintain_aspect:
                    img.thumbnail((size, size), self._Image.Resampling.LANCZOS)
                else:
                    img = img.resize((size, size), self._Image.Resampling.LANCZOS)

                if output_format == "JPEG":
                    img = self._prepare_for_jpeg(img)

                return self._encode_thumbnail(img, output_format)
            except Exception as e:
                logger.error(f"Failed to create thumbnail: {e}")
                raise ImageProcessingError(
                    f"Failed to create thumbnail: {e}", "thumbnail"
                )

        return self._thumbnail_cache.get_or_compute(key, compute)

    def create_thumbnails(
        self,
        image_data: bytes,
        sizes: Optional[List[int]] = None,
        output_format: str = "JPEG",
    ) -> Dict[int, Tuple[bytes, int, int]]:
        """
        Create multiple thumbnails at standard sizes.

        Args:
            image_data: Raw image bytes
            sizes: List of sizes (defaults to ThumbnailSize values)
            output_format: Output format

        Returns:
            Dict mapping size to (bytes, width, height)
        """
        if sizes is None:
            sizes = [s.value for s in ThumbnailSize]

        # Serve every already-cached size directly and decode the source only
        # for the missing ones (a second upload of the same image is free).
        digest = content_hash(image_data)
        results: Dict[int, Tuple[bytes, int, int]] = {}
        misses = []
        for size in sizes:
            key = self._thumbnail_key(digest, size, output_format)
            cached = self._thumbnail_cache.get(key)
            if cached is not None:
                results[size] = cached
            else:
                misses.append((size, key))
        if not misses:
            return results

        try:
            # Open source image once
            source_img = self._Image.open(io.BytesIO(image_data))
            self._validate_image_dimensions(source_img, len(image_data))

            # Decode the source at the largest requested scale, not at full
            # resolution. ``thumbnail()`` can ask the JPEG decoder for a
            # reduced-size decode (``draft``) only while the image is still
            # lazy; the per-size ``copy()`` below loads the image, so without
            # this every upload decoded the full-size frame once and then
            # resized it down for each thumbnail. ``draft`` is a no-op for
            # formats other than JPEG/MPO, so their behaviour is unchanged.
            largest = max(size for size, _key in misses)
            source_img.draft(None, (largest, largest))

            # Prepare image for JPEG if needed (transparency handle)
            if output_format == "JPEG":
                source_img = self._prepare_for_jpeg(source_img)
            elif source_img.mode == "P" and "transparency" in source_img.info:
                source_img = source_img.convert("RGBA")

            # One decode for the whole fan-out. Every size below reads this
            # buffer through a shared view instead of copying it.
            source_img.load()

            for size, key in misses:
                try:
                    # ``thumbnail`` never mutates the pixels it reads: it
                    # rebinds ``self.im`` to a reduced/resized result. A view
                    # over the shared buffer is therefore enough isolation,
                    # while a real ``copy()`` duplicated the whole decoded
                    # frame once per size (72 MB per variant for a 24 MP PNG)
                    # only to be discarded. The encoded bytes are identical:
                    # each size resizes the same source pixels as before.
                    img = _shared_source_view(source_img)
                    img.thumbnail((size, size), self._Image.Resampling.LANCZOS)
                    value = self._encode_thumbnail(img, output_format)
                    results[size] = value
                    self._thumbnail_cache.put(key, value)
                    self._thumbnail_cache.record_compute()
                except Exception as e:
                    logger.warning(f"Failed to create thumbnail at size {size}: {e}")

            return results
        except Exception as e:
            logger.error(f"Failed to process thumbnails: {e}")
            return results

    def resize(
        self,
        image_data: bytes,
        width: Optional[int] = None,
        height: Optional[int] = None,
        maintain_aspect: bool = True,
        output_format: Optional[str] = None,
    ) -> Tuple[bytes, int, int]:
        """
        Resize image to specified dimensions.

        Args:
            image_data: Raw image bytes
            width: Target width (None to calculate from height)
            height: Target height (None to calculate from width)
            maintain_aspect: Maintain aspect ratio
            output_format: Output format (None to keep original)

        Returns:
            Tuple of (resized bytes, width, height)
        """
        if width is None and height is None:
            raise ImageProcessingError("Must specify width or height", "resize")

        try:
            img = self._Image.open(io.BytesIO(image_data))

            # Security: Validate dimensions before processing
            self._validate_image_dimensions(img, len(image_data))

            original_format = img.format

            if maintain_aspect:
                orig_w, orig_h = img.size
                if width and height:
                    ratio = min(width / orig_w, height / orig_h)
                    new_w = int(orig_w * ratio)
                    new_h = int(orig_h * ratio)
                elif width:
                    ratio = width / orig_w
                    new_w = width
                    new_h = int(orig_h * ratio)
                else:
                    assert height is not None  # Checked at function start
                    ratio = height / orig_h
                    new_w = int(orig_w * ratio)
                    new_h = height
            else:
                new_w = width or img.width
                new_h = height or img.height

            img = img.resize((new_w, new_h), self._Image.Resampling.LANCZOS)

            out_format = output_format or original_format or "PNG"

            if out_format == "JPEG":
                img = self._prepare_for_jpeg(img)

            output = io.BytesIO()
            save_kwargs: Dict[str, Any] = {"format": out_format}

            if out_format in ("JPEG", "WEBP"):
                save_kwargs["quality"] = self._quality
            if self._optimize and out_format in ("JPEG", "PNG"):
                save_kwargs["optimize"] = True

            img.save(output, **save_kwargs)

            return output.getvalue(), img.width, img.height
        except Exception as e:
            logger.error(f"Failed to resize image: {e}")
            raise ImageProcessingError(f"Failed to resize image: {e}", "resize")

    def convert_format(
        self,
        image_data: bytes,
        output_format: str,
        quality: Optional[int] = None,
    ) -> bytes:
        """
        Convert image to different format.

        Args:
            image_data: Raw image bytes
            output_format: Target format (JPEG, PNG, WEBP, etc.)
            quality: Quality for lossy formats

        Returns:
            Converted image bytes
        """
        try:
            img = self._open_validated(image_data)

            if output_format == "JPEG":
                img = self._prepare_for_jpeg(img)

            output = io.BytesIO()
            save_kwargs: Dict[str, Any] = {"format": output_format}

            if output_format in ("JPEG", "WEBP"):
                save_kwargs["quality"] = quality or self._quality
            if self._optimize and output_format in ("JPEG", "PNG"):
                save_kwargs["optimize"] = True

            img.save(output, **save_kwargs)

            return output.getvalue()
        except Exception as e:
            logger.error(f"Failed to convert image format: {e}")
            raise ImageProcessingError(f"Failed to convert format: {e}", "convert")

    def strip_metadata(
        self, image_data: bytes, output_format: Optional[str] = None
    ) -> bytes:
        """
        Strip EXIF and other metadata from image.

        When the re-encoded output is JPEG the image is first flattened onto
        opaque white exactly like :meth:`convert_format` and :meth:`resize`
        do, because JPEG can store neither a palette nor an alpha channel.

        Args:
            image_data: Raw image bytes
            output_format: Output format (None to keep original)

        Returns:
            Image bytes without metadata
        """
        try:
            img = self._open_validated(image_data)
            original_format = img.format

            # ``Image.new`` starts a palette image with a fresh, all-black
            # palette, and ``paste`` copies raw palette *indices* rather than
            # decoded colours -- so a ``P``-mode source was rebuilt with every
            # index decoded through that blank palette and came out solid
            # black. Carry the palette (and its transparency index) across so
            # the pixels keep the colours the source image actually draws.
            img_no_exif = self._Image.new(img.mode, img.size)
            if img.mode in ("P", "PA"):
                palette = img.getpalette()
                if palette:
                    img_no_exif.putpalette(palette)
                if "transparency" in img.info:
                    img_no_exif.info["transparency"] = img.info["transparency"]
            img_no_exif.paste(img)

            out_format = output_format or original_format or "PNG"

            if out_format == "JPEG":
                # Same JPEG transparency flattening every other re-encode
                # entry point applies: JPEG cannot store a palette or an
                # alpha channel, so a source in ``P``/``PA``/``RGBA``/``LA``
                # has to be composited onto opaque white or the save either
                # fails outright ("cannot write mode RGBA as JPEG") or drops
                # the alpha channel and writes transparency as black.
                img_no_exif = self._prepare_for_jpeg(img_no_exif)

            output = io.BytesIO()
            save_kwargs: Dict[str, Any] = {"format": out_format}

            if out_format in ("JPEG", "WEBP"):
                save_kwargs["quality"] = self._quality

            img_no_exif.save(output, **save_kwargs)

            return output.getvalue()
        except Exception as e:
            logger.error(f"Failed to strip metadata: {e}")
            raise ImageProcessingError(
                f"Failed to strip metadata: {e}", "strip_metadata"
            )

    def is_supported(self, content_type: str) -> bool:
        """Check if content type is supported."""
        return content_type.lower() in self.SUPPORTED_FORMATS

    def get_format_extension(self, format_name: str) -> str:
        """Get file extension for format."""
        return self.FORMAT_EXTENSIONS.get(format_name.upper(), ".bin")
