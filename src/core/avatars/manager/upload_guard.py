"""Shared, fail-closed guards for every media upload surface.

Avatars, icons, custom emojis, soundboard sounds and stickers all accept
client-supplied bytes with a client-supplied ``Content-Type``. A caller may
lie about either half of that pair, so this module is the single source of
truth for the defensive checks that must hold on *all* of them:

* the declared media type must agree with the bytes' magic signature;
* a payload may not be a *polyglot* (two container signatures, or a valid
  container with markup smuggled inside it);
* a payload may not carry active content (``<script>``, event handlers,
  ``javascript:`` URIs, ...) in any position, not just at the front.

Every check fails closed: anything that cannot be inspected is rejected.
The module deliberately has no heavyweight imports (Pillow, the database,
config) so it can be imported from route and manager layers alike without
side effects.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import threading
from collections import OrderedDict
from pathlib import Path

__all__ = [
    "UploadContentError",
    "PathGuardError",
    "DecompressionLimitError",
    "normalize_mime",
    "detect_containers",
    "contains_active_content",
    "contains_tracking_metadata",
    "is_markup_payload",
    "is_polyglot",
    "clear_scan_memo",
    "assert_safe_media_payload",
    "declared_type_matches_bytes",
    "verify_upload_content",
    "serve_payload_is_safe",
    "sanitize_upload_filename",
    "confined_path",
    "header_safe_filename",
    "content_disposition",
    "extension_for_content_type",
    "BLOCKED_MIMES",
]


class UploadContentError(ValueError):
    """Raised when uploaded bytes do not honestly match their declaration."""


class PathGuardError(ValueError):
    """Raised when a generated filename/path would escape its base directory."""


class DecompressionLimitError(ValueError):
    """Raised when decoded data exceeds a hard ceiling or compression ratio."""


# Content types that must never be accepted for, or served as, raster media.
# Kept in sync with ``svg_guard`` but local so this module stays independent.
BLOCKED_MIMES = frozenset(
    {
        "image/svg+xml",
        "image/svg",
        "application/svg+xml",
        "text/html",
        "application/xhtml+xml",
        "text/javascript",
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "text/ecmascript",
    }
)

_UNSPECIFIED_MIMES = frozenset({"", "application/octet-stream", "binary/octet-stream"})

# How much of the payload to inspect. The largest upload this module guards is
# 5 MiB (avatar/emoji ``max_file_size``), so the old 4 MiB head left a 1 MiB
# blind spot in which active markup or a second container could be smuggled
# past every check. Scan a little more than the largest accepted body so the
# whole upload is always inspected, and fail closed in the enforcement
# functions when a payload is bigger than this (see ``_too_large_to_inspect``).
_SCAN_LIMIT = 8 * 1024 * 1024

# A leading markup prefix anywhere in the scanned head means the payload is
# a document, never an opaque image/audio container.
_MARKUP_PREFIXES = (
    b"<svg",
    b"<?xml",
    b"<html",
    b"<!doctype",
    b"<!entity",
    b"<foreignobject",
)

# Active-content tokens, checked case-insensitively across the whole scanned
# head (not only the beginning). This is what catches a polyglot such as a
# valid GIF followed by ``<script>`` payload data.
_ACTIVE_TOKENS = (
    b"<script",
    b"</script",
    b"javascript:",
    b"vbscript:",
    b"data:text/html",
    b"<foreignobject",
    b"<iframe",
    b"<embed",
    b"<object",
    b"<link",
    b"<meta",
    b"<base",
)

# HTML/SVG attribute syntax permits arbitrary whitespace around ``=`` (e.g.
# ``<img src=x onerror ="...">`` or ``onload\t=``). Matching the literal
# ``onerror=`` let those textbook XSS payloads through. Match the handler name
# followed by optional whitespace and ``=`` instead. The name list is explicit
# so random binary data cannot trip the check the way a broad ``on\w+=`` would.
_EVENT_HANDLER_NAMES = (
    "onload",
    "onerror",
    "onclick",
    "onmouseover",
    "onmouseenter",
    "onmouseleave",
    "onmousedown",
    "onmouseup",
    "ondblclick",
    "onfocus",
    "onblur",
    "onchange",
    "oninput",
    "onsubmit",
    "onkeydown",
    "onkeyup",
    "onkeypress",
    "oncontextmenu",
    "ondrag",
    "ondrop",
    "onwheel",
    "onscroll",
    "ontoggle",
    "onplay",
    "onplaying",
    "onpause",
    "onbegin",
    "onend",
    "onanimationstart",
    "onanimationend",
    "onanimationiteration",
    "ontransitionend",
    "onmessage",
    "onstorage",
    "onhashchange",
    "onpageshow",
    "onpagehide",
    "onbeforeunload",
    "onreset",
    "oninvalid",
    "onselect",
    "onabort",
    "oncanplay",
    "onloadeddata",
    "onloadedmetadata",
    "onprogress",
    "onratechange",
    "onseeked",
    "onseeking",
    "onstalled",
    "onsuspend",
    "ontimeupdate",
    "onvolumechange",
    "onwaiting",
    "oncopy",
    "onpaste",
    "oncut",
    "onpointerdown",
    "onpointerup",
    "onpointerover",
    "onpointerenter",
    "onpointermove",
)
_ACTIVE_EVENT_RE = re.compile(
    rb"\b(?:" + b"|".join(name.encode() for name in _EVENT_HANDLER_NAMES) + rb")\s*=",
    re.IGNORECASE,
)

# HTML numeric-entity obfuscation of the colon in "javascript:" etc.
_ENTITY_COLON = re.compile(rb"&#(?:x0*3a|0*58);?", re.IGNORECASE)

# Declared media type -> set of container markers that satisfy it. ``riff``
# is accepted for webp/wav because a truncated RIFF header is ambiguous and
# existing valid-upload fixtures rely on that tolerance.
_MIME_TO_CONTAINERS: dict[str, frozenset[str]] = {
    "image/png": frozenset({"png"}),
    "image/apng": frozenset({"png"}),
    "image/gif": frozenset({"gif"}),
    "image/jpeg": frozenset({"jpeg"}),
    "image/jpg": frozenset({"jpeg"}),
    "image/webp": frozenset({"webp", "riff"}),
    "audio/mpeg": frozenset({"mp3"}),
    "audio/mp3": frozenset({"mp3"}),
    "audio/ogg": frozenset({"ogg"}),
    "audio/wav": frozenset({"wav", "riff"}),
    "audio/x-wav": frozenset({"wav", "riff"}),
    "audio/wave": frozenset({"wav", "riff"}),
    "audio/webm": frozenset({"webm"}),
    "application/json": frozenset({"json"}),
}

# Long, low-collision signatures that can be searched for anywhere in the
# scanned head. The bare 3-byte JPEG SOI marker (and the loose ``0xFF 0xEx``
# MP3 sync) are intentionally excluded as too short -- they occur by chance in
# random compressed data. A JPEG SOI followed by any *standard* marker byte is
# four bytes with a negligible false-positive rate, so it is safe to search for
# here (see ``_EMBEDDED_JPEG_RE`` below). Covering only the APPn markers left a
# hole: a JPEG whose first segment is DQT/SOF/DHT/SOS (all perfectly valid)
# could be hidden after a PNG/GIF and passed the polyglot detector.
_EMBEDDED_SIGNATURES: dict[bytes, str] = {
    b"\x89PNG\r\n\x1a\n": "png",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    b"OggS": "ogg",
    b"WAVE": "wav",
    b"WEBP": "webp",
    b"ID3": "mp3",
    b"\x1aE\xdf\xa3": "webm",
    b"<!doctype": "markup",
    b"<svg": "markup",
    b"<html": "markup",
    b"<?xml": "markup",
}

_BINARY_CONTAINERS = frozenset(
    {"png", "gif", "jpeg", "webp", "wav", "mp3", "ogg", "webm", "riff"}
)

# SOI (FF D8) followed by any standard JPEG marker code is a 4-byte,
# low-collision signature. The old explicit list only covered APP0/APP1/APP8,
# so a second JPEG beginning with DQT (FF DB), SOF0 (FF C0), DHT (FF C4),
# SOS (FF DA) or a comment (FF FE) slipped past the polyglot check when it was
# embedded after a valid PNG/GIF. Marker codes 0xC0-0xCF, 0xDA, 0xDB, 0xDD,
# 0xE0-0xEF and 0xFE are all valid "first segment" markers for a JPEG stream.
_EMBEDDED_JPEG_RE = re.compile(rb"\xff\xd8\xff[\xc0-\xcf\xda\xdb\xdd\xe0-\xef\xfe]")


def normalize_mime(content_type: str | None) -> str:
    """Lower-case a media type, dropping any ``; charset=...`` parameters."""
    return (content_type or "").split(";", 1)[0].strip().lower()


def _head(data: bytes, limit: int = _SCAN_LIMIT) -> bytes:
    # Decode HTML references *before* lower-casing: entity names are
    # case-sensitive (``&Tab;`` is valid, ``&tab;`` is not).
    return _html_unescape_bytes(bytes(data[:limit])).lower()


# Browsers decode HTML character references before they resolve a URL or apply
# markup semantics. The active-content classifier therefore has to inspect a
# *normalised* copy: ``javascript&colon;``, ``onerror&Tab;=`` and ``&lt;svg``
# are all script-capable to a browser even though the raw bytes contain none
# of the literal tokens below. Latin-1 maps every raw byte 1:1 to a code point
# and back, so binary container signatures survive untouched; only ``&...;``
# sequences are rewritten. Unmappable characters produced by an entity are
# dropped (they cannot form any ASCII security token we scan for).
def _html_unescape_bytes(data: bytes) -> bytes:
    try:
        return html.unescape(data.decode("latin-1")).encode("latin-1", "ignore")
    except Exception:
        return data


def _markers_from_head(data: bytes, head: bytes) -> frozenset[str]:
    """Derive container markers from an already-normalised scan head.

    Split out so every guard can share a single lower-cased copy of a payload
    (up to 4 MiB) instead of rebuilding it for each individual check.
    """
    found: set[str] = set()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        found.add("png")
    elif data.startswith((b"GIF87a", b"GIF89a")):
        found.add("gif")
    elif data.startswith(b"\xff\xd8\xff"):
        found.add("jpeg")
    elif data.startswith(b"RIFF"):
        if data[8:12] == b"WEBP":
            found.add("webp")
        elif data[8:12] == b"WAVE":
            found.add("wav")
        else:
            found.add("riff")
    elif data.startswith(b"ID3") or (
        len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0
    ):
        found.add("mp3")
    elif data.startswith(b"OggS"):
        found.add("ogg")
    elif data.startswith(b"\x1aE\xdf\xa3"):
        found.add("webm")

    if any(prefix in head for prefix in _MARKUP_PREFIXES):
        found.add("markup")
    # Find a second container smuggled after the leading one (the classic
    # polyglot trick). Only high-entropy signatures are searched to keep
    # false positives inside compressed image/audio data negligible.
    for signature, marker in _EMBEDDED_SIGNATURES.items():
        if signature.lower() in head:
            found.add(marker)
    if _EMBEDDED_JPEG_RE.search(head):
        found.add("jpeg")
    if head.lstrip().startswith((b"{", b"[")):
        try:
            json.loads(bytes(data).decode("utf-8"))
            found.add("json")
        except Exception:
            pass
    return frozenset(found)


def _too_large_to_inspect(data: bytes) -> bool:
    """True when a payload is larger than the guard can fully inspect.

    Enforcement callers must fail closed on this: truncating the scan head
    would otherwise let a payload hide active content or a second container
    past the cut-off and still be accepted.
    """
    try:
        return len(data) > _SCAN_LIMIT
    except Exception:
        return True


def _scan_payload(data: bytes) -> tuple[frozenset[str], bytes]:
    """Inspect a payload once: return (container markers, active-check head).

    Building the lower-cased scan head is the costly part of every guard (up
    to ``_SCAN_LIMIT`` bytes are copied and normalised). Sharing it lets the
    serve path do the whole defense-in-depth check with a single allocation
    instead of four separate whole-buffer passes.
    """
    if not data:
        return frozenset(), b""
    head = _head(data)
    return _markers_from_head(data, head), _ENTITY_COLON.sub(b":", head)


# One avatar upload runs the same whole-payload guard three times over the
# *same* bytes: route validation (``assert_safe_media_payload``), the manager's
# re-validation, and the declared-type match (``declared_type_matches_bytes``).
# Each pass costs O(payload) Python-level normalisation -- hundreds of
# milliseconds for a multi-megabyte image -- so the repeated work, not the
# Pillow decode, dominated upload latency. Remember the (markers, active
# content) verdict for the most recent payloads, keyed by the SHA-256 of the
# exact bytes: a hit can only ever be the identical payload, and the values are
# small (a frozenset of marker names plus a bool), so the memo stays tiny.
# It is bounded and thread-safe; a miss simply recomputes.
_SCAN_MEMO_MAX = 64
_scan_memo: "OrderedDict[bytes, tuple[frozenset[str], bool]]" = OrderedDict()
_scan_memo_lock = threading.Lock()


def clear_scan_memo() -> None:
    """Drop cached scan verdicts (tests and long-lived reconfigurations)."""
    with _scan_memo_lock:
        _scan_memo.clear()


def _inspect_payload(data: bytes) -> tuple[frozenset[str], bool]:
    """Return ``(container markers, carries active content)`` for ``data``.

    The payload is normalised at most once per distinct byte string while its
    verdict stays in the bounded memo. Callers keep their own error handling;
    exceptions from the scan propagate exactly as before.
    """
    if not data:
        return frozenset(), False
    digest = hashlib.sha256(data).digest()
    with _scan_memo_lock:
        cached = _scan_memo.get(digest)
        if cached is not None:
            _scan_memo.move_to_end(digest)
            return cached
    markers, active_head = _scan_payload(data)
    verdict = (markers, _has_active_content(active_head))
    with _scan_memo_lock:
        _scan_memo[digest] = verdict
        while len(_scan_memo) > _SCAN_MEMO_MAX:
            _scan_memo.popitem(last=False)
    return verdict


def _has_active_content(active_head: bytes) -> bool:
    if any(token in active_head for token in _ACTIVE_TOKENS):
        return True
    return _ACTIVE_EVENT_RE.search(active_head) is not None


def _is_polyglot_markers(markers: frozenset[str]) -> bool:
    binary = markers & _BINARY_CONTAINERS
    if len(binary) > 1:
        return True
    return bool(binary and "markup" in markers)


def detect_containers(data: bytes) -> frozenset[str]:
    """Identify every container signature present in ``data``.

    Both the leading magic bytes and markup/JSON markers anywhere in the
    scanned head are considered, so a polyglot reports more than one marker.
    """
    if not data:
        return frozenset()
    return _inspect_payload(data)[0]


def contains_active_content(data: bytes) -> bool:
    """True when the payload carries script-capable constructs anywhere."""
    if not data:
        return False
    return _inspect_payload(data)[1]


# Markers for metadata that can carry payloads or track users (EXIF/GPS,
# XMP, IPTC, Photoshop resources, PNG eXIf/text chunks). Checked on the
# re-encoded output so a stripped input cannot smuggle metadata back in.
_TRACKING_METADATA_MARKERS = (
    b"Exif\x00\x00",
    b"http://ns.adobe.com/xap/",
    b"<x:xmpmeta",
    b"\x00\x00Adobe",
    b"Photoshop 3.0",
    b"eXIf",
    b"iTXt",
    b"tEXt",
    b"zTXt",
)


def contains_tracking_metadata(data: bytes) -> bool:
    """True when re-encoded bytes still contain EXIF/XMP/text metadata."""
    if not data:
        return False
    try:
        head = bytes(data[:_SCAN_LIMIT])
    except Exception:
        return True
    return any(marker in head for marker in _TRACKING_METADATA_MARKERS)


def is_markup_payload(data: bytes) -> bool:
    """True when the payload looks like an XML/HTML document (incl. SVG)."""
    return "markup" in detect_containers(data)


def is_polyglot(data: bytes) -> bool:
    """True when ``data`` tries to be two formats at once.

    Rejects both a payload with two distinct binary container signatures and
    a valid binary container that also carries markup (e.g. a GIF whose tail
    is an SVG/HTML document).
    """
    return _is_polyglot_markers(detect_containers(data))


def serve_payload_is_safe(content_type: str | None, data: bytes) -> bool:
    """Single-pass equivalent of the route's defense-in-depth serve check.

    Mirrors ``is_serve_safe`` (blocked type -> markup -> polyglot -> active
    content) but scans the payload once. Fail closed on inspection errors.
    """
    if normalize_mime(content_type) in BLOCKED_MIMES:
        return False
    try:
        if _too_large_to_inspect(data):
            return False
        markers, has_active = _inspect_payload(data)
    except Exception:
        return False
    if "markup" in markers:
        return False
    if _is_polyglot_markers(markers):
        return False
    return not has_active


def declared_type_matches_bytes(content_type: str | None, data: bytes) -> bool:
    """True when the declared type agrees with the payload's magic bytes.

    Unknown types (e.g. an operator-allowed TIFF) carry no signature in this
    guard, so they are left to the image decoder rather than rejected here.
    """
    required = _MIME_TO_CONTAINERS.get(normalize_mime(content_type))
    if required is None:
        return True
    return bool(_inspect_payload(data)[0] & required)


def assert_safe_media_payload(data: bytes) -> None:
    """Reject markup, polyglots and active content without checking MIME.

    Used at the HTTP boundary, where a merely *malformed* image should keep
    flowing to the manager's existing Pillow validation (which returns an
    honest generic 400), but an actively malicious payload must be stopped.
    """
    if _too_large_to_inspect(data):
        raise UploadContentError("Payload too large to inspect safely")
    markers, has_active = _inspect_payload(data)
    if "markup" in markers:
        raise UploadContentError("Markup documents are not allowed")
    if has_active or _is_polyglot_markers(markers):
        raise UploadContentError("Active or polyglot content detected")


def verify_upload_content(
    content_type: str | None,
    data: bytes,
    *,
    expected_mime: str | None = None,
    allow_unspecified: bool = False,
) -> str:
    """Verify declared type, magic bytes and absence of active content.

    Returns the normalised declared media type on success. Raises
    :class:`UploadContentError` (fail closed) on the first failing check.

    ``expected_mime`` overrides the declared type for the magic-byte match;
    managers use it to pin the type to the format they actually detected.
    ``allow_unspecified`` tolerates an absent/octet-stream declaration, which
    some older clients send for otherwise valid bytes.
    """
    normalized = normalize_mime(content_type)
    if normalized in BLOCKED_MIMES:
        raise UploadContentError("Active document content types are not allowed")
    if _too_large_to_inspect(data):
        raise UploadContentError("Payload too large to inspect safely")

    markers, has_active = _inspect_payload(data)
    if "markup" in markers:
        raise UploadContentError("Markup documents are not allowed")
    if has_active or _is_polyglot_markers(markers):
        raise UploadContentError("Active or polyglot content detected")

    expected = normalize_mime(expected_mime) if expected_mime else normalized
    if expected in _UNSPECIFIED_MIMES:
        if allow_unspecified:
            return normalized or "application/octet-stream"
        raise UploadContentError("Missing content type")
    required = _MIME_TO_CONTAINERS.get(expected)
    if required is None:
        raise UploadContentError(f"Unsupported media type: {expected}")
    if not (markers & required):
        raise UploadContentError("Content does not match declared media type")
    return normalized


# ---------------------------------------------------------------------------
# Filename / path confinement and header-safe Content-Disposition
# ---------------------------------------------------------------------------

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEADER_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f\";\\]")

_MIME_EXTENSIONS: dict[str, str] = {
    "image/png": "png",
    "image/apng": "png",
    "image/gif": "gif",
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/webp": "webp",
    "image/svg+xml": "svg",
    "audio/mpeg": "mp3",
    "audio/mp3": "mp3",
    "audio/ogg": "ogg",
    "audio/wav": "wav",
    "audio/x-wav": "wav",
    "audio/wave": "wav",
    "audio/webm": "webm",
    "application/json": "json",
}


def sanitize_upload_filename(
    value: object | None, *, default: str = "file", max_length: int = 128
) -> str:
    """Return a single safe filename component derived from ``value``.

    Directory separators (both POSIX and Windows), null bytes, traversal
    markers and header metacharacters are removed; the result is a plain
    ASCII basename. Never returns an empty string.
    """
    text = str(value or "")
    # Keep only the final component after either separator style.
    text = text.replace("\\", "/").rsplit("/", 1)[-1]
    if ".." in text:
        text = text.replace("..", "_")
    text = _SAFE_FILENAME_RE.sub("_", text)
    text = _HEADER_UNSAFE_RE.sub("_", text)
    text = text.strip("._") or default
    if len(text) > max_length:
        stem, ext = os.path.splitext(text)
        if ext and len(ext) <= 8:
            text = stem[: max_length - len(ext)] + ext
        else:
            text = text[:max_length]
    return text or default


def confined_path(base_dir: object, *parts: object) -> Path:
    """Build a path from safe components and prove it stays under ``base_dir``.

    ``resolve()`` collapses ``..`` and follows symlinks, so the final
    containment check catches both lexical traversal and a symlink planted
    inside the base directory.
    """
    base = Path(str(base_dir)).resolve()
    for part in parts:
        raw = str(part or "")
        if not raw or ".." in raw or "/" in raw.replace("\\", "/") or "\x00" in raw:
            raise PathGuardError("Unsafe path component")
    candidate = base.joinpath(
        *(sanitize_upload_filename(part, default="file") for part in parts)
    ).resolve()
    try:
        inside = candidate.is_relative_to(base)
    except AttributeError:  # pragma: no cover - Python < 3.9 fallback
        inside = os.path.commonpath([str(base), str(candidate)]) == str(base)
    if candidate == base or not inside:
        raise PathGuardError("Generated path escapes its base directory")
    return candidate


def header_safe_filename(value: object | None, *, default: str = "download") -> str:
    """Return a filename safe to place inside an HTTP header value."""
    name = sanitize_upload_filename(value, default=default, max_length=120)
    return _HEADER_UNSAFE_RE.sub("_", name) or default


def content_disposition(
    filename: object | None, *, disposition: str = "attachment"
) -> str:
    """Build a header-injection-proof ``Content-Disposition`` value."""
    kind = disposition if disposition in ("inline", "attachment") else "attachment"
    return f'{kind}; filename="{header_safe_filename(filename)}"'


def extension_for_content_type(
    content_type: str | None, *, default: str = "bin"
) -> str:
    """Map a media type to a confined, lowercase file extension."""
    return _MIME_EXTENSIONS.get(normalize_mime(content_type), default)


# ---------------------------------------------------------------------------
# Decompression limits (image decodes and archive extraction)
# ---------------------------------------------------------------------------

# Hard ceiling on the *decoded* byte count of any single upload. Well above
# every legitimate avatar/emoji/sticker payload we accept.
MAX_DECODED_BYTES = 256 * 1024 * 1024

# Refuse a decoded payload that is more than this many times larger than its
# compressed form, but only once the output is big enough that a legitimate
# compressible image (e.g. a flat-colour logo) cannot trip the check.
MAX_DECOMPRESSION_RATIO = 2048
_RATIO_MIN_DECODED_BYTES = 8 * 1024 * 1024

# Archive extraction caps.
MAX_ARCHIVE_ENTRIES = 1024
MAX_ARCHIVE_TOTAL_BYTES = 256 * 1024 * 1024


def check_decompression_ratio(
    compressed_bytes: int,
    decoded_bytes: int,
    *,
    hard_ceiling: int = MAX_DECODED_BYTES,
    max_ratio: int = MAX_DECOMPRESSION_RATIO,
    label: str = "payload",
) -> int:
    """Enforce a hard decoded-byte ceiling and a maximum expansion ratio.

    Returns ``decoded_bytes`` on success. Raises
    :class:`DecompressionLimitError` (fail closed) when either limit is
    exceeded. The ratio check only engages for outputs above a small floor so
    highly-compressible but legitimate small images are not rejected.
    """
    try:
        decoded = int(decoded_bytes)
        compressed = int(compressed_bytes)
    except (TypeError, ValueError) as exc:
        raise DecompressionLimitError(f"Invalid {label} size") from exc
    if decoded < 0 or compressed < 0:
        raise DecompressionLimitError(f"Invalid {label} size")
    if decoded > hard_ceiling:
        raise DecompressionLimitError(
            f"Decoded {label} size {decoded} exceeds hard ceiling {hard_ceiling}"
        )
    if (
        decoded > _RATIO_MIN_DECODED_BYTES
        and compressed > 0
        and decoded // compressed > max_ratio
    ):
        raise DecompressionLimitError(
            f"Decoded {label} expansion ratio exceeds {max_ratio}:1"
        )
    return decoded


def check_image_decode_limits(
    compressed_bytes: int,
    width: int,
    height: int,
    *,
    frames: int = 1,
    bytes_per_pixel: int = 4,
) -> int:
    """Estimate decoded image bytes (including all frames) and cap them."""
    try:
        frames = max(1, int(frames))
        estimated = int(width) * int(height) * int(bytes_per_pixel) * frames
    except (TypeError, ValueError) as exc:
        raise DecompressionLimitError("Invalid image dimensions") from exc
    return check_decompression_ratio(compressed_bytes, estimated, label="image")


def check_archive_entries(
    entries: list[tuple[str, int]],
    *,
    total_bytes: int | None = None,
) -> int:
    """Validate archive metadata before extracting anything.

    ``entries`` is a list of ``(name, uncompressed_size)`` pairs. Enforces a
    maximum entry count, a cumulative byte ceiling and a per-entry expansion
    ratio. Returns the total uncompressed size on success.
    """
    if len(entries) > MAX_ARCHIVE_ENTRIES:
        raise DecompressionLimitError("Archive has too many entries")
    declared = (
        int(total_bytes)
        if total_bytes is not None
        else sum(int(size) for _, size in entries)
    )
    if declared > MAX_ARCHIVE_TOTAL_BYTES:
        raise DecompressionLimitError(
            f"Archive declares {declared} bytes, above hard ceiling"
        )
    total = 0
    for name, size in entries:
        # Reject traversal-bearing member names before any extraction.
        if not name or ".." in str(name) or "/" in str(name).replace("\\", "/"):
            raise PathGuardError("Unsafe archive member name")
        entry_size = int(size)
        total += entry_size
        if total > MAX_ARCHIVE_TOTAL_BYTES:
            raise DecompressionLimitError("Archive total size exceeds hard ceiling")
    return total
