"""
QR code generation endpoints.
"""

import importlib.util
import io
from typing import Any, Protocol, cast

from fastapi import APIRouter, HTTPException, Query, Response, status
from src.api.schemas.common import ErrorResponse
import utils.logger as logger

# ``qrcode`` (and its Pillow image backend) is only needed by the /qr endpoint,
# but this module is imported whenever the API router is built -- on every
# process start, long before anyone asks for a QR image. Probe for the package
# cheaply here and load its symbols on first use instead. The module-level
# names stay attributes so callers and tests can keep patching them, and the
# loader only fills placeholders (never a patched value).
try:
    QRCODE_AVAILABLE = importlib.util.find_spec("qrcode") is not None
except (ImportError, ValueError):
    QRCODE_AVAILABLE = False

qrcode: Any = None
PyPNGImage: Any = None
_qrcode_symbols_loaded = False


def _ensure_qrcode_symbols() -> None:
    """Import the ``qrcode`` symbols on first QR generation use."""
    global _qrcode_symbols_loaded, QRCODE_AVAILABLE, qrcode, PyPNGImage

    if _qrcode_symbols_loaded:
        return
    _qrcode_symbols_loaded = True
    try:
        import qrcode as _qrcode
        from qrcode.image.pure import PyPNGImage as _PyPNGImage
    except ImportError:
        QRCODE_AVAILABLE = False
        return
    if qrcode is None:
        qrcode = _qrcode
    if PyPNGImage is None:
        PyPNGImage = _PyPNGImage


class _QRCode(Protocol):
    def add_data(self, data: str) -> None: ...

    def make(self, fit: bool = True) -> None: ...

    def make_image(self, **kwargs: Any) -> Any: ...


class _QRCodeConstants(Protocol):
    ERROR_CORRECT_L: int


class _QRCodeModule(Protocol):
    constants: _QRCodeConstants

    def QRCode(
        self,
        *,
        version: None,
        error_correction: int,
        box_size: int,
        border: int,
    ) -> _QRCode: ...


router = APIRouter(tags=["Utilities"])


@router.get(
    "/qr",
    summary="Generate QR code",
    responses={
        200: {
            "description": "The generated QR code image",
            "content": {"image/png": {}, "image/jpeg": {}},
        },
        400: {"model": ErrorResponse, "description": "Invalid input data"},
        503: {"model": ErrorResponse, "description": "QR dependency missing"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def generate_qr(
    data: str = Query(
        ...,
        min_length=1,
        max_length=1024,
        description="The data to encode in the QR code",
    ),
    size: str = Query(
        "200x200",
        max_length=16,
        description="Size of the image in pixels (e.g., 200x200)",
    ),
    format: str = Query("png", max_length=8, description="Image format (png or jpg)"),
) -> Response:
    """
    Generate a QR code image locally.

    This replaces external services like qrserver.com for better privacy and reliability.
    """
    if not data:
        logger.warning("QR generation requested with no data")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Data is required"}},
        )
    if format.lower() not in ("png", "jpg", "jpeg"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Unsupported format"}},
        )
    _ensure_qrcode_symbols()
    if qrcode is None:
        logger.warning("QR generation unavailable: qrcode dependency missing")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": {"code": 503, "message": "QR code dependency missing"}},
        )

    from fastapi.concurrency import run_in_threadpool

    qrcode_module = cast(_QRCodeModule, qrcode)

    def _generate():
        try:
            try:
                width, height = map(int, size.split("x"))
            except (ValueError, AttributeError):
                width, height = 200, 200

            # Limit size to reasonable values
            width = max(10, min(1000, width))
            height = max(10, min(1000, height))

            # Create QR code
            qr = qrcode_module.QRCode(
                version=None,  # Automatically determine version
                error_correction=qrcode_module.constants.ERROR_CORRECT_L,
                box_size=10,
                border=4,
            )
            qr.add_data(data)
            qr.make(fit=True)

            img = cast(Any, qr.make_image(fill_color="black", back_color="white"))

            # Resize to requested dimensions if supported (PIL image)
            if hasattr(img, "resize") and callable(getattr(img, "resize", None)):
                img = img.resize((width, height))

            img_io = io.BytesIO()
            save_format = "PNG" if format.lower() == "png" else "JPEG"
            img.save(img_io, save_format)
            return (
                img_io.getvalue(),
                "image/png" if save_format == "PNG" else "image/jpeg",
            )
        except Exception as e:
            logger.error(f"Failed to generate QR code in thread: {e}", exc_info=True)
            raise e

    try:
        image_bytes, content_type = await run_in_threadpool(_generate)
        return Response(
            content=image_bytes,
            media_type=content_type,
            headers={
                # ``data`` is caller-supplied and routinely carries secrets
                # (TOTP otpauth:// URIs, one-time login links, invite codes).
                # A public/max-age policy lets a shared proxy or CDN store the
                # rendered image and serve it to a different user of that
                # cache, and leaves the secret at rest in cache storage. Fail
                # closed: never let this response be stored by a shared cache.
                "Cache-Control": "no-store",  # caller data may carry TOTP secrets / login links
                # No hardcoded CORS grant: a QR can encode TOTP secrets,
                # one-time links or invite codes, so any origin must not be
                # able to read it. The response-policy middleware applies the
                # configured origin allowlist instead.
            },
        )
    except Exception as e:
        if isinstance(e, HTTPException):
            raise
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
