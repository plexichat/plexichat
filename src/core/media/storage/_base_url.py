"""Shared gate for operator-configured media base URLs.

``media.local_url`` and ``media.database_url`` are operator configuration, but
each becomes the origin of every client-facing media link returned by the
local and database storage backends' ``get_url`` (upload replies, thumbnails
and signed URLs). The canonical values are same-origin relative paths; an
operator may also point a backend at a CDN with an absolute http(s) base URL.
Embedded credentials, a backslash authority, control characters, a
non-http(s) scheme or a protocol-relative authority must never reach clients
verbatim, where the browser can read a different host than ``urlparse``.

Every non-default value is therefore screened by the shared URL shape gate
used for the other configured outbound URLs (``require_http_url``), and
relative paths are kept strictly same-origin. A rejected value fails closed:
construction aborts instead of storing an unsafe origin.
"""

from typing import Any

from src.core.security.hardening import (
    HardeningViolation,
    reject_control_characters,
    require_http_url,
)

from ..exceptions import StorageError


def validate_media_base_url(
    value: Any, default: str, field: str, backend: str
) -> str:
    """Return a configured media base URL that passed the shared shape gate.

    ``default`` (the documented same-origin path) and other single-slash
    relative paths stay usable. Anything else must be an absolute HTTP(S) URL
    that passes :func:`require_http_url`. Invalid values raise
    :class:`StorageError` so the unsafe origin is never stored.
    """
    raw = str(value or "").strip()
    if not raw:
        return default
    if raw == default:
        return raw
    try:
        if raw.startswith("/") and not raw.startswith("//"):
            # A same-origin relative path is allowed, but it must not hide an
            # authority (``//host``), userinfo (``@``) or a backslash that the
            # browser and urlparse would resolve differently.
            reject_control_characters(raw, field)
            if "\\" in raw or "@" in raw or "://" in raw:
                raise HardeningViolation(
                    f"{field} must be a same-origin path or absolute http(s) URL"
                )
            return raw
        return require_http_url(raw, field)
    except HardeningViolation as exc:
        raise StorageError(f"Invalid {field}", backend=backend) from exc
