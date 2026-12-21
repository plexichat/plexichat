"""
Media security validation - Magic byte validation and executable blocking.

Provides security checks for uploaded files including:
- Magic byte validation to prevent MIME type spoofing
- Executable file blocking
- Path traversal prevention
- Filename sanitization
- XML/SVG sanitization via defusedxml + element allow-list
"""

# SECURITY: ``defusedxml`` is a hard runtime dependency for the
# SVG/proper-XML sanitization in :class:`FileValidator`. Plexichat
# refuses to import this module without it, because falling back to
# stdlib ``xml.etree`` would re-enable XXE / billion-laughs
# processing of attacker-controlled SVG payloads. This module-load
# guard runs for every entry point that imports this validation
# module (web server via ``app.py``, the CLI, migration tools, and
# admin-tools), not just those that go through the FastAPI factory.
from importlib.util import find_spec

if find_spec("defusedxml") is None:  # pragma: no cover
    raise ImportError(
        "defusedxml is required for safe SVG/XML handling in plexichat. "
        "Install it with: pip install defusedxml"
    ) from None

import os
import re
from typing import Optional, Tuple

import utils.logger as logger
import utils.config as config

from src.core.media.security.settings import FileSecuritySettings


# defusedxml blocks entity expansion (billion-laughs / XXE) but places no limit
# on the number of elements a document may contain. A small SVG built from many
# tiny elements is expanded by the parser into a huge ElementTree, pinning a
# worker's CPU and RAM (a ~200 KB payload of 200k ``<g/>`` nodes already takes
# ~20 s and tens of MiB). Bound the element budget and fail closed. Legitimate
# icons are far below this; keep it generous to avoid false rejections.
MAX_SVG_ELEMENTS = 10_000


# SVG allow-lists consulted on every SVG upload. They are pure invariants, so
# build them once at import time instead of re-running ``frozenset(...)`` on
# every ``_sanitize_svg`` call. Membership/prefix checks are unchanged, so a
# disallowed element or unsafe URI still fails closed.
_SVG_ALLOWED_ELEMENTS = frozenset(
    {
        "svg",
        "g",
        "defs",
        "symbol",
        "use",
        "title",
        "desc",
        "metadata",
        "style",
        "rect",
        "circle",
        "ellipse",
        "line",
        "polyline",
        "polygon",
        "path",
        "text",
        "tspan",
        "textPath",
        "marker",
        "mask",
        "clipPath",
        "linearGradient",
        "radialGradient",
        "stop",
        "pattern",
        "image",
        "view",
        "switch",
        "animate",
        "animateTransform",
        "animateMotion",
        "set",
        "mpath",
        "feBlend",
        "feColorMatrix",
        "feComponentTransfer",
        "feComposite",
        "feConvolveMatrix",
        "feDiffuseLighting",
        "feDisplacementMap",
        "feDistantLight",
        "feFlood",
        "feFuncA",
        "feFuncB",
        "feFuncG",
        "feFuncR",
        "feGaussianBlur",
        "feImage",
        "feMerge",
        "feMergeNode",
        "feMorphology",
        "feOffset",
        "fePointLight",
        "feSpecularLighting",
        "feSpotLight",
        "feTile",
        "feTurbulence",
    }
)
_SVG_URI_ATTRS = frozenset({"href", "xlink:href", "src", "action", "formaction"})
_SVG_SAFE_URI_SCHEMES = frozenset({"", "#", "http", "https"})
_SVG_SAFE_DATA_PREFIXES = (
    "data:image/png;",
    "data:image/jpeg;",
    "data:image/gif;",
    "data:image/webp;",
    "data:image/svg+xml;",
)


# Magic byte signatures for common file types
MAGIC_SIGNATURES = {
    # Images
    "image/jpeg": [(0, b"\xff\xd8\xff")],
    "image/png": [(0, b"\x89PNG\r\n\x1a\n")],
    "image/gif": [(0, b"GIF87a"), (0, b"GIF89a")],
    "image/webp": [(0, b"RIFF"), (8, b"WEBP")],  # RIFF....WEBP
    "image/bmp": [(0, b"BM")],
    "image/tiff": [(0, b"II*\x00"), (0, b"MM\x00*")],
    "image/x-icon": [(0, b"\x00\x00\x01\x00"), (0, b"\x00\x00\x02\x00")],
    "image/svg+xml": [(0, b"<svg"), (0, b"<?xml")],  # SVG/XML magic bytes
    # Videos
    "video/mp4": [(4, b"ftyp")],  # ftyp at offset 4
    "video/webm": [(0, b"\x1a\x45\xdf\xa3")],
    "video/quicktime": [(4, b"ftyp")],
    "video/x-msvideo": [(0, b"RIFF"), (8, b"AVI ")],
    "video/x-matroska": [(0, b"\x1a\x45\xdf\xa3")],
    # Audio
    "audio/mpeg": [
        (0, b"\xff\xfb"),
        (0, b"\xff\xfa"),
        (0, b"\xff\xf3"),
        (0, b"\xff\xf2"),
        (0, b"ID3"),
    ],
    # ``audio/mp3`` is the alias the voice route advertises for the same MP3
    # container; without an entry here it was exempt from magic validation.
    "audio/mp3": [
        (0, b"\xff\xfb"),
        (0, b"\xff\xfa"),
        (0, b"\xff\xf3"),
        (0, b"\xff\xf2"),
        (0, b"ID3"),
    ],
    "audio/ogg": [(0, b"OggS")],
    "audio/wav": [(0, b"RIFF"), (8, b"WAVE")],
    "audio/webm": [(0, b"\x1a\x45\xdf\xa3")],
    "audio/flac": [(0, b"fLaC")],
    "audio/aac": [(0, b"\xff\xf1"), (0, b"\xff\xf9")],
    # Documents
    "application/pdf": [(0, b"%PDF")],
    "application/zip": [(0, b"PK\x03\x04"), (0, b"PK\x05\x06"), (0, b"PK\x07\x08")],
    "application/x-rar-compressed": [(0, b"Rar!\x1a\x07")],
    "application/x-7z-compressed": [(0, b"7z\xbc\xaf\x27\x1c")],
    "application/gzip": [(0, b"\x1f\x8b")],
    # Office documents (ZIP-based)
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": [
        (0, b"PK\x03\x04")
    ],
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": [
        (0, b"PK\x03\x04")
    ],
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": [
        (0, b"PK\x03\x04")
    ],
    # Web formats
    "text/html": [(0, b"<html"), (0, b"<!DOCTYPE html")],
    "application/xml": [(0, b"<?xml")],
    # Text types - no magic bytes
    "text/plain": [],
    "text/markdown": [],
    "text/csv": [],
    "application/json": [],
}

# Dangerous executable extensions
BLOCKED_EXTENSIONS = {
    # Windows executables
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".msi",
    ".msp",
    ".msc",
    ".pif",
    ".scr",
    ".hta",
    ".cpl",
    ".msu",
    # Windows scripts
    ".ps1",
    ".psm1",
    ".psd1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".ws",
    ".wsf",
    ".wsc",
    ".wsh",
    # Unix executables
    ".sh",
    ".bash",
    ".zsh",
    ".csh",
    ".ksh",
    ".run",
    ".bin",
    ".elf",
    # Libraries
    ".dll",
    ".so",
    ".dylib",
    # Java
    ".jar",
    ".class",
    # Python (can be dangerous)
    ".py",
    ".pyc",
    ".pyo",
    ".pyw",
    # Other
    ".app",
    ".deb",
    ".rpm",
    ".dmg",
    ".pkg",
    ".reg",
    ".inf",
    ".lnk",
    ".url",
}

# Dangerous MIME types
BLOCKED_MIME_TYPES = {
    "application/x-executable",
    "application/x-msdos-program",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-sh",
    "application/x-shellscript",
    "application/x-bat",
    "application/x-msi",
    "application/vnd.microsoft.portable-executable",
    "application/x-java-archive",
    "application/java-archive",
}


# DEEP: active markup / script tokens smuggled into a file that declares a
# browser-renderable type. ``_sanitize_svg`` only runs when the declared type
# is exactly ``image/svg+xml``, so a polyglot such as PNG magic bytes followed
# by ``<svg onload=...>`` declared as ``image/png`` used to sail through the
# magic-byte check and be stored verbatim. These ASCII sequences have a
# negligible collision rate inside compressed image/audio bytes (unlike the
# short binary container signatures whose chance occurrences make a full
# polyglot detector unsuitable here), so scanning for them does not reject
# legitimate media.
_ACTIVE_MARKUP_TOKENS = (
    b"<svg",
    b"<script",
    b"</script",
    b"<foreignobject",
    b"<iframe",
    b"<embed",
    b"<object",
    b"javascript:",
    b"vbscript:",
    b"data:text/html",
)
# ``_sanitize_css`` runs once per ``<style>`` element on every SVG upload and
# used to build this scanner with ``re.compile(...)`` on each pass through the
# element-walk loop. The pattern and flags are invariant, so compile them once
# at import; ``finditer``/``group(1)`` semantics are unchanged.
_SVG_CSS_URL_PATTERN = re.compile(
    r'url\s*\(\s*[\'"]?([^\'"]*)[\'"]?\s*\)', re.IGNORECASE
)
# HTML/SVG permit whitespace before ``=`` (``onload =...``, ``onerror\t=``),
# so match the handler name followed by optional whitespace and ``=``.
_ACTIVE_EVENT_RE = re.compile(
    rb"\bon(?:load|error|click|mouseover|mouseenter|mousedown|mouseup|"
    rb"dblclick|focus|blur|change|input|submit|keydown|keyup|keypress|"
    rb"contextmenu|drag|drop|wheel|scroll|toggle|play|playing|pause|"
    rb"begin|end|animationstart|animationend|animationiteration|"
    rb"transitionend|message|storage|hashchange|pageshow|beforeunload)\s*=",
    re.IGNORECASE,
)
# How much of the payload to inspect. 8 MiB covers every default per-type
# image/audio limit; for larger streams the leading window still catches a
# polyglot placed near the container header (the common case).
ACTIVE_MARKUP_SCAN_LIMIT = 8 * 1024 * 1024
_BROWSER_RENDERABLE_PREFIXES = ("image/", "video/", "audio/")


def contains_active_markup(file_data: bytes) -> bool:
    """True when browser-renderable bytes carry markup/script at any offset.

    Fail closed on inspection errors. Callers gate this on the declared type
    so inert document uploads (e.g. ``text/plain`` served as a download) are
    not rejected for legitimately containing markup-like text.
    """
    try:
        head = bytes(file_data[:ACTIVE_MARKUP_SCAN_LIMIT]).lower()
    except Exception:
        return True
    if any(token in head for token in _ACTIVE_MARKUP_TOKENS):
        return True
    return _ACTIVE_EVENT_RE.search(head) is not None


def is_browser_renderable(content_type: str) -> bool:
    """Whether ``content_type`` may be rendered inline by a browser."""
    return (content_type or "").lower().startswith(_BROWSER_RENDERABLE_PREFIXES)


class FileValidator:
    """Validates uploaded files for security."""

    def __init__(self):
        """Initialize validator with config."""
        self._config = self._load_config()

    def _load_config(self) -> FileSecuritySettings:
        """Load the typed security settings, refusing wrong-typed values.

        This used to collapse the config into a dict of ``.get`` calls, so a
        misspelled key silently selected the permissive default and nothing was
        logged. ``FileSecuritySettings`` makes the defaults explicit and raises
        on a value of the wrong type; see that module.
        """
        media_config = config.get("media", {}) or {}
        security_config = media_config.get("security", {}) or {}
        return FileSecuritySettings.from_mapping(
            security_config,
            default_extensions=BLOCKED_EXTENSIONS,
            default_mime_types=BLOCKED_MIME_TYPES,
        )

    def validate_magic_bytes(
        self, file_data: bytes, content_type: str
    ) -> Tuple[bool, Optional[str]]:
        """
        Validate file content matches declared content type using magic bytes.

        Args:
            file_data: Raw file bytes
            content_type: Declared content type

        Returns:
            Tuple of (is_valid, error_message)
        """
        if not self._config.magic_byte_validation:
            return True, None

        ct_lower = content_type.lower()

        # SECURITY: RIFF-family containers share the ``RIFF`` header; only
        # the form type at offset 8 discriminates WebP/WAVE/AVI. The
        # signature loop below matches ANY listed signature and the old
        # fallback accepted any ``RIFF`` prefix, so WAV bytes declared as
        # ``image/webp`` (and vice versa) passed. Require the matching
        # form type, exactly as the media proxy sniff does. This runs
        # before the <16-byte bypass so a truncated RIFF header cannot
        # slip through as "too small to validate" either.
        if ct_lower in (
            "image/webp",
            "audio/wav",
            "audio/x-wav",
            "video/x-msvideo",
        ):
            if ct_lower == "image/webp":
                expected_form = b"WEBP"
            elif ct_lower == "video/x-msvideo":
                expected_form = b"AVI "
            else:
                expected_form = b"WAVE"
            if (
                len(file_data) >= 12
                and file_data[:4] == b"RIFF"
                and file_data[8:12] == expected_form
            ):
                return True, None
            return (
                False,
                f"File content does not match declared type: {content_type}",
            )

        if len(file_data) < 16:
            return True, None  # Too small to validate

        # If we don't have signatures for this type, allow through
        if ct_lower not in MAGIC_SIGNATURES:
            return True, None

        signatures = MAGIC_SIGNATURES[ct_lower]

        # Text types have no magic bytes
        if not signatures:
            return True, None

        # Check if file matches any valid signature (case-insensitive for
        # text-based formats). Only the signature window is ever compared, so
        # lower-case just that slice: the old ``file_data.lower()`` copied the
        # whole body (6.45 ms per 8 MiB, 90 ms per 50 MiB) for a comparison
        # that never reads past the last signature offset. ``bytes.lower`` is
        # ASCII per byte, so slicing first is exactly equivalent to lowering
        # first.
        for offset, sig in signatures:
            end = offset + len(sig)
            if len(file_data) >= end and file_data[offset:end].lower() == sig.lower():
                return True, None

        # No container fallbacks past this point: ``video/mp4`` /
        # ``video/quicktime`` are matched by their offset-4 ``ftyp``
        # signature above (``ftyp`` merely present somewhere in the first
        # bytes is not an ISO-BMFF box header), and the RIFF family was
        # discriminated by form type at the top of this method.

        logger.warning(f"Magic byte validation failed for content type: {content_type}")
        return False, f"File content does not match declared type: {content_type}"

    def is_executable_blocked(
        self, filename: str, content_type: str
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if file is a blocked executable type.

        Args:
            filename: Original filename
            content_type: MIME type

        Returns:
            Tuple of (is_blocked, error_message)
        """
        if not self._config.block_executables:
            return False, None

        # Check extension
        ext = os.path.splitext(filename.lower())[1]
        if ext in self._config.blocked_extensions:
            logger.warning(f"Blocked executable extension: {ext}")
            return True, f"File type not allowed: {ext}"

        # Check MIME type
        if content_type.lower() in self._config.blocked_mime_types:
            logger.warning(f"Blocked executable MIME type: {content_type}")
            return True, f"Content type not allowed: {content_type}"

        return False, None

    def sanitize_filename(self, filename: str) -> str:
        """
        Sanitize filename to prevent path traversal and other attacks.

        Args:
            filename: Original filename

        Returns:
            Sanitized filename
        """
        import posixpath

        # Normalize path separators first (handle both Unix and Windows paths)
        filename = filename.replace("\\", "/")

        # Extract just the filename part (remove all path components)
        filename = posixpath.basename(filename)

        # Remove null bytes
        filename = filename.replace("\x00", "")

        # Remove path traversal attempts - repeatedly replace until no more
        while ".." in filename:
            filename = filename.replace("..", "")

        # Remove control characters
        filename = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", filename)

        # Limit length
        name, ext = os.path.splitext(filename)
        if len(name) > 200:
            name = name[:200]
        if len(ext) > 20:
            ext = ext[:20]

        filename = name + ext

        # Ensure not empty
        if not filename or filename.strip() == "":
            filename = "unnamed_file"

        return filename

    def validate_file(
        self, file_data: bytes, filename: str, content_type: str
    ) -> Tuple[bool, Optional[str], str]:
        """
        Perform all security validations on a file.

        Args:
            file_data: Raw file bytes
            filename: Original filename
            content_type: MIME type

        Returns:
            Tuple of (is_valid, error_message, sanitized_filename)
        """
        # Sanitize filename first
        safe_filename = self.sanitize_filename(filename)

        # Check for blocked executables
        is_blocked, error = self.is_executable_blocked(safe_filename, content_type)
        if is_blocked:
            return False, error, safe_filename

        # Validate magic bytes
        is_valid, error = self.validate_magic_bytes(file_data, content_type)
        if not is_valid:
            return False, error, safe_filename

        # SECURITY: SVG XSS sanitization via real XML parsing + an
        # explicit element/attribute allow-list. The previous
        # implementation did a regex substring scan against an
        # attacker-supplied byte stream (``<script``, ``onclick``,
        # ``javascript:``); that scan is trivially bypassable via
        # CDATA sections, XML entities, mixed-case tags, NULL-byte
        # insertion, ``xlink:href`` usage in ``<use>`` elements, or
        # any of the standard SMIL/foreignObject vectors. We now:
        #   1) parse the SVG as XML using ``defusedxml`` (which
        #      disables DTD/entity-resolution primitives),
        #   2) walk the parsed tree and reject any node whose
        #      element name is NOT in the structural allow-list,
        #   3) reject any attribute starting with ``on`` (event
        #      handlers) OR whose key matches a known-dangerous
        #      href binding (``href``, ``xlink:href``,
        #      ``src``) AND whose resolved URI scheme is not in the
        #      safe-scheme list,
        #   4) fail CLOSED on any parse error (defusedxml raises on
        #      XXE/billion-laughs by design).
        if content_type.lower() == "image/svg+xml":
            is_safe, reason = self._sanitize_svg(file_data)
            if not is_safe:
                logger.warning(f"Unsafe SVG blocked: {reason}")
                return False, "Unsafe content detected in SVG file", safe_filename

        # DEEP: reject active markup regardless of the declared type. A file
        # claiming a raster/video/audio type whose bytes carry ``<svg
        # onload=...>`` is a polyglot that never reaches the SVG sanitizer
        # above; storing it verbatim reintroduces stored-XSS material.
        if is_browser_renderable(content_type) and contains_active_markup(file_data):
            logger.warning("Active markup blocked in browser-renderable upload")
            return (
                False,
                "File contains active or markup content",
                safe_filename,
            )

        return True, None, safe_filename

    @staticmethod
    def _sanitize_svg(file_data: bytes) -> tuple:
        """Parse + allow-list SVG ``file_data``. Returns (ok, reason)."""
        # Allow-lists are module-level constants (built once at import time),
        # not rebuilt with frozenset(...) on each SVG upload.

        def _check_uri(value: str) -> bool:
            v = value.strip().lower()
            if not v:
                return True
            for prefix in _SVG_SAFE_DATA_PREFIXES:
                if v.startswith(prefix):
                    return True
            # Strip and inspect the scheme; reject javascript:, vbscript:,
            # data:text/html, file:, ftp:, gopher:, ws:, wss:, etc.
            if ":" in v:
                scheme = v.split(":", 1)[0]
                if scheme not in {"http", "https"} and not v.startswith("#"):
                    return False
            return True

        def _sanitize_css(css_content: str) -> Tuple[bool, str]:
            """
            Sanitize CSS content to prevent CSS-based XSS attacks.

            Blocks dangerous patterns like:
            - url(javascript:...)
            - url(vbscript:...)
            - url(data:text/html,...)
            - url(file:...)
            - url(ftp:...)
            - url(gopher:...)
            - url(ws:...)
            - url(wss:...)
            """
            for match in _SVG_CSS_URL_PATTERN.finditer(css_content):
                url_value = match.group(1).strip()

                # First, check if it's a safe data URI (data:image/...)
                if url_value.startswith("data:"):
                    # Only allow data: URIs for safe image types
                    safe_data_prefixes = (
                        "data:image/png;",
                        "data:image/jpeg;",
                        "data:image/gif;",
                        "data:image/webp;",
                        "data:image/svg+xml;",
                    )
                    if not any(
                        url_value.startswith(prefix) for prefix in safe_data_prefixes
                    ):
                        return (
                            False,
                            f"unsafe_data_uri:{url_value} detected in style element",
                        )
                    continue  # Safe data URI, continue to next check

                # Check for dangerous schemes in url()
                dangerous_schemes = {
                    "javascript:",
                    "vbscript:",
                    "file:",
                    "ftp:",
                    "gopher:",
                    "ws:",
                    "wss:",
                    "data:text/html:",
                    "data:text/javascript:",
                    "data:application/javascript:",
                }

                for scheme in dangerous_schemes:
                    if url_value.startswith(scheme):
                        return (
                            False,
                            f"dangerous_css_url:{scheme} detected in style element",
                        )

                # Check for external references that could be used for tracking
                # Block any external domain references in url()
                if url_value and not url_value.startswith("#"):
                    # Block any external HTTP/HTTPS references in style elements
                    # to prevent tracking and exfiltration
                    return (
                        False,
                        f"external_reference:{url_value} detected in style element",
                    )

            return True, ""

        try:
            try:
                from defusedxml.ElementTree import fromstring as _dx_fromstring
            except ImportError:
                # SECURITY: defusedxml is required for safe SVG
                # parsing. We deliberately do NOT fall back to stdlib
                # ElementTree because stdlib honours external
                # entities / billion-laughs by default. Refuse the
                # file outright when defusedxml is missing rather
                # than risk a fallback that re-introduces XXE.
                logger.critical(
                    "defusedxml is not installed; refusing SVG file "
                    "rather than risk XXE / entity-expansion XSS."
                )
                return False, "defusedxml_unavailable"

            # Cap decode to a sane size so a multi-MiB SVG cannot
            # exhaust worker memory during sanitation.
            try:
                text = file_data[: 4 * 1024 * 1024].decode("utf-8", errors="replace")
            except Exception:
                return False, "decode_failed"
            # Cheap, fail-closed pre-parse guard: every element needs at least
            # one '<' in well-formed XML, so this over-counts (closing tags,
            # comments, CDATA) but never under-counts. Reject before the parser
            # is allowed to allocate a giant tree for the payload.
            if text.count("<") > MAX_SVG_ELEMENTS * 2:
                return False, "too_many_elements"
            try:
                root = _dx_fromstring(text)
            except Exception as parse_exc:
                # defusedxml raises ParseError on entity expansion
                # / XXE — that's a HIGH finding and must NOT silently
                # pass as "the SVG is fine".
                return False, f"xml_parse_failed:{type(parse_exc).__name__}"

            # Walk the tree. We refuse on any element that is
            # outside the structural allow-list AND on any
            # attribute that is event-handler (``on*``) or that
            # carries a non-allow-listed URI scheme.
            stack = [root]
            visited = 0
            while stack:
                elem = stack.pop()
                visited += 1
                if visited > MAX_SVG_ELEMENTS:
                    return False, "too_many_elements"
                tag = elem.tag
                # ElementTree tags are ``{namespace}localname``.
                if isinstance(tag, str) and tag.startswith("{"):
                    local = tag.split("}", 1)[1].lower()
                else:
                    local = (tag or "").lower()
                if local not in _SVG_ALLOWED_ELEMENTS:
                    return (
                        False,
                        f"disallowed_element:{local!r}",
                    )
                try:
                    attr_dict = elem.attrib or {}
                except Exception:
                    attr_dict = {}
                for attr_key, attr_val in attr_dict.items():
                    lower_key = attr_key.lower()
                    # ElementTree namespaced attributes come back as
                    # ``{ns}localname`` -- normalise to ``local``.
                    if lower_key.startswith("{") and "}" in lower_key:
                        lower_key = lower_key.split("}", 1)[1]
                    if lower_key.startswith("on"):
                        return False, f"event_handler_attr:{lower_key!r}"
                    if lower_key in _SVG_URI_ATTRS and isinstance(attr_val, str):
                        if not _check_uri(attr_val):
                            return (
                                False,
                                f"unsafe_uri:{lower_key}={attr_val!r}",
                            )

                # SMIL animation elements (``animate``/``set``/``animateMotion``)
                # mutate attributes *after* the static allow-list pass above.
                # A payload such as
                #   <animate attributeName="xlink:href" to="javascript:alert(1)"/>
                # or <set attributeName="onload" to="alert(1)"/> therefore slips
                # past the checks on the literal ``href``/``on*`` attributes and
                # yields stored XSS once the SVG is rendered. Fail closed: never
                # let animation target a URI-bearing or event-handler attribute,
                # and reject any animation value carrying a dangerous URI scheme.
                if local in ("animate", "animatetransform", "animatemotion", "set"):
                    raw_target = None
                    for attr_key in attr_dict:
                        if attr_key.lower().split("}", 1)[-1] == "attributename":
                            raw_target = attr_dict[attr_key]
                            break
                    if isinstance(raw_target, str):
                        target = raw_target.strip().lower()
                        # Normalise both ElementTree ``{ns}local`` and the
                        # ``xlink:href`` lexical form used in SVG source.
                        target = target.split("}", 1)[-1].split(":", 1)[-1]
                        if target.startswith("on") or target in _SVG_URI_ATTRS:
                            return (
                                False,
                                f"unsafe_animation_target:{raw_target!r}",
                            )
                    for anim_key in ("to", "from", "by", "values"):
                        for attr_key, attr_val in attr_dict.items():
                            if (
                                attr_key.lower().split("}", 1)[-1] == anim_key
                                and isinstance(attr_val, str)
                                and not _check_uri(attr_val)
                            ):
                                return (
                                    False,
                                    f"unsafe_animation_value:{anim_key}={attr_val!r}",
                                )
                # Special handling for style elements to sanitize CSS content
                if local == "style" and elem.text:
                    css_content = elem.text.strip()
                    if css_content:
                        is_safe, css_reason = _sanitize_css(css_content)
                        if not is_safe:
                            return False, css_reason
                # Special handling for use, image, and feImage elements
                # to enforce stricter URI validation
                if local in ("use", "image", "feimage"):
                    # For these elements, only allow local references (#) or
                    # trusted external domains if explicitly configured
                    for attr_key, attr_val in attr_dict.items():
                        lower_key = attr_key.lower()
                        if lower_key.startswith("{") and "}" in lower_key:
                            lower_key = lower_key.split("}", 1)[1]
                        if lower_key in ("href", "xlink:href") and isinstance(
                            attr_val, str
                        ):
                            v = attr_val.strip().lower()
                            if v and not v.startswith("#"):
                                # Block all external references for use, image, and feImage
                                # to prevent SVG injection and tracking
                                return (
                                    False,
                                    f"external_reference:{lower_key}={v!r}",
                                )
                # Walk children without iterating the live tree
                # during mutation.
                try:
                    stack.extend(list(elem))
                except TypeError as exc:
                    # A leaf node has no children; anything else is a parse
                    # problem and the fail-closed handler below reports it.
                    logger.debug(f"validation: leaf node child walk stopped: {exc}")
            return True, ""
        except Exception as exc:
            # Catch-all: any unexpected failure must FAIL CLOSED.
            logger.error(f"SVG sanitation unexpected error: {exc}")
            return False, "sanitize_error"


# Singleton instance
_validator: Optional[FileValidator] = None


def get_validator() -> FileValidator:
    """Get or create the file validator instance."""
    global _validator
    if _validator is None:
        _validator = FileValidator()
    return _validator


def validate_file(
    file_data: bytes, filename: str, content_type: str
) -> Tuple[bool, Optional[str], str]:
    """Convenience function to validate a file."""
    return get_validator().validate_file(file_data, filename, content_type)


def sanitize_filename(filename: str) -> str:
    """Convenience function to sanitize a filename."""
    return get_validator().sanitize_filename(filename)
