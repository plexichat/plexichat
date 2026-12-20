"""
Artifact export renderers - format helpers for the artifact download route.

Extracted from ``routes/artifacts.py`` to keep each module focused (and under
reviewable size); the symbols are re-exported by ``routes/artifacts.py`` so
existing import paths remain stable.

Every renderer treats artifact payloads as USER-AUTHORED content: rich-text
HTML is passed through an allowlist sanitizer before it is embedded in an
export document, and every other branch escapes its content explicitly.
"""

import hashlib
import html as _html
import json
import re
import zipfile
from html.parser import HTMLParser
from io import BytesIO, StringIO
from typing import Any, Dict, Iterable, Iterator, List, Optional

from src.core.artifacts.export import security as export_security
from src.core.database.cache.request_local import coalesced_cache_get

# ``reportlab`` is deliberately NOT imported here. This module is pulled in
# at application startup (``routes/__init__`` registers the artifacts router,
# which re-exports these helpers) and by non-PDF callers such as the admin
# notes sanitizer, yet reportlab is only needed by the PDF renderer below.
# Each PDF-only function imports it locally instead, so startup and every
# non-PDF export/sanitize path avoid the heavy import entirely; Python caches
# the module afterwards, so repeat PDF exports do not re-pay it.


def _json_loads(value: Any) -> Any:
    """Parse a JSON string without raising; returns any other value unchanged."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return value
    return value


def _artifact_field_for_request(prefix: str, values: tuple, loader) -> Any:
    """Derive one stored artifact field at most once per request.

    A single export request derives the same stored payload field twice:
    ``_artifact_export_text`` extracts readable text for the response body and
    bounded summary, and ``_artifact_export_html`` renders the download
    document from that same field; both normalize the identical JSON blob.
    Memoise the derivation by a digest of exactly the values the renderer reads,
    so one export pays a single parse instead of two. The key never holds the
    content itself, and a changed field maps to a different key, so no stale
    value can cross requests.
    """
    parts: List[str] = []
    for value in values:
        if isinstance(value, str):
            parts.append(value)
        elif value is None:
            parts.append("")
        else:
            parts.append(json.dumps(value, sort_keys=True, default=str))
    key = (
        prefix
        + hashlib.sha256("\x00".join(parts).encode("utf-8", "replace")).hexdigest()
    )
    return coalesced_cache_get(key, loader=loader)


# === HTML sanitization (defense against stored XSS via payload content) ====


# Allowlisted tags for exported rich text. Everything else is dropped (its
# text content is preserved); script/style contents are removed entirely.
_ALLOWED_TAGS = frozenset(
    {
        "a",
        "abbr",
        "b",
        "blockquote",
        "br",
        "caption",
        "code",
        "col",
        "colgroup",
        "dd",
        "del",
        "div",
        "dl",
        "dt",
        "em",
        "figcaption",
        "figure",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "i",
        "img",
        "ins",
        "kbd",
        "li",
        "mark",
        "ol",
        "p",
        "pre",
        "q",
        "s",
        "small",
        "span",
        "strong",
        "sub",
        "sup",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "u",
        "ul",
    }
)
_VOID_TAGS = frozenset({"br", "col", "hr", "img"})
# Only benign attributes survive; anything that can execute code or change
# the export document's own identity is stripped.
_URL_ATTRIBUTES = {"href": "a", "src": "img"}
_SAFE_URL_SCHEMES = ("http:", "https:", "mailto:")
# Browsers ignore ASCII tab/newline/CR (and other C0 controls) inside URLs, so
# "java\tscript:alert(1)" executes as "javascript:alert(1)". Strip EVERY C0
# control, DEL and space character before scheme checks so the scheme check
# sees exactly what the browser will see.
_URL_JUNK_RE = re.compile(r"[\x00-\x20\x7f]")

# A URI scheme prefix per RFC 3986. A relative-path reference may not contain
# a colon in its first segment, so any value matching this is either an
# absolute URI or a malformed relative reference -- it must never fall through
# to the "benign relative URL" branch below.
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _safe_url(value: str) -> Optional[str]:
    """Return ``value`` when it is a benign absolute/relative URL."""
    candidate = _URL_JUNK_RE.sub("", value or "")
    lowered = candidate.lower()
    if lowered.startswith(("javascript:", "vbscript:", "data:", "file:")):
        return None
    # A leading "//" is not a same-document relative path: it is a
    # network-path reference that inherits the document's scheme and selects a
    # *different authority*. In a standalone HTML export opened from disk that
    # becomes a UNC path (``file://attacker/share``), which can leak the
    # viewer's NTLM credentials on Windows; served over HTTP it navigates
    # off-origin. Browsers normalise backslashes to slashes in special schemes,
    # so ``\\host``, ``/\host`` and ``\/host`` are the same reference and must
    # be refused as well. Reject them here instead of letting the relative-url
    # branch below hand an attacker-chosen authority to the exported document.
    if len(candidate) >= 2 and candidate[0] in "/\\" and candidate[1] in "/\\":
        return None
    # A scheme followed by a backslash or a single slash is NOT a relative
    # URL. Browsers normalise backslashes to slashes for special schemes, so
    # ``http:\evil.example`` and ``https:/\evil.example`` are resolved as
    # absolute URLs to an attacker-chosen authority. Requiring the literal
    # ``"://"`` here was the hole: it let those spellings reach the relative
    # branch above and ship inside the export. Any scheme-looking prefix is
    # now validated explicitly instead.
    if _URL_SCHEME_RE.match(candidate):
        if lowered.startswith(("http://", "https://", "mailto:")):
            return candidate
        return None
    if "://" not in candidate and not candidate.startswith("#"):
        # Relative URL - fine inside a standalone document.
        return candidate
    # Scheme-looking values with no recognised prefix (e.g. ``custom://x``)
    # are not benign relative references either; keep the previous refusal.
    return None


class _AllowlistHTMLSanitizer(HTMLParser):
    """Rebuild an HTML fragment keeping only allowlisted tags/attributes.

    Text outside allowed tags is preserved (escaped); text inside
    ``script``/``style``/``iframe`` bodies is dropped entirely; event-handler
    and style attributes never survive.
    """

    _DROP_CONTENT_TAGS = frozenset(
        {"script", "style", "iframe", "object", "embed", "noscript", "template"}
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._out: List[str] = []
        self._drop_depth = 0

    def handle_starttag(self, tag: str, attrs: List[Any]) -> None:
        tag = tag.lower()
        if tag in self._DROP_CONTENT_TAGS:
            if tag not in _VOID_TAGS:
                self._drop_depth += 1
            return
        if self._drop_depth:
            return
        if tag not in _ALLOWED_TAGS:
            return
        parts = [tag]
        for name, value in attrs:
            if not isinstance(name, str):
                continue
            name = name.lower()
            if name.startswith("on") or name in ("style", "formaction"):
                continue
            if value is None:
                continue
            str_value = str(value)
            if name in _URL_ATTRIBUTES:
                safe = _safe_url(str_value)
                if safe is None:
                    continue
                str_value = safe
            parts.append(f'{name}="{_html.escape(str_value, quote=True)}"')
        rendered = "<" + " ".join(parts) + ">"
        if tag in _VOID_TAGS:
            rendered = rendered[:-1] + "/>"
        self._out.append(rendered)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._DROP_CONTENT_TAGS:
            if self._drop_depth:
                self._drop_depth -= 1
            return
        if self._drop_depth:
            return
        if tag in _ALLOWED_TAGS and tag not in _VOID_TAGS:
            self._out.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._drop_depth or not data:
            return
        self._out.append(_html.escape(data, quote=False))

    def result(self) -> str:
        return "".join(self._out)


def sanitize_rich_html(value: str) -> str:
    """Sanitize user-authored rich text down to a safe allowlisted subset.

    Used wherever plexiscribe ``content_html`` is embedded verbatim (e.g. the
    HTML export): scripts, event handlers, style attributes and dangerous URLs
    never survive, while ordinary formatting markup and its escaped text do.
    """
    if not isinstance(value, str) or not value:
        return ""
    try:
        parser = _AllowlistHTMLSanitizer()
        parser.feed(value)
        parser.close()
    except Exception:
        # Fail closed: if the fragment cannot be parsed cleanly it is reduced
        # to fully-escaped plain text instead of being embedded raw.
        return _html.escape(value, quote=False)
    return parser.result()


# === Payload shape normalization ===========================================


def _artifact_scribe_html_uncached(payload: Dict[str, Any]) -> str:
    """Return the content HTML of a plexiscribe payload across stored shapes.

    The editor historically stored ``payload.document`` as a serialized JSON
    string while the launcher templates stored it as a dict with a direct
    ``content_html`` key. Both (and a nested ``document.document`` shape) are
    normalized here so exports and text extraction never return raw JSON.
    """
    doc = _json_loads(payload.get("document"))
    if isinstance(doc, dict):
        if isinstance(doc.get("content_html"), str):
            return doc["content_html"]
        inner = doc.get("document")
        if isinstance(inner, dict) and isinstance(inner.get("content_html"), str):
            return inner["content_html"]
    top = payload.get("content_html")
    if isinstance(top, str):
        return top
    return ""


def _artifact_scribe_html(payload: Dict[str, Any]) -> str:
    """Cache-backed view of :func:`_artifact_scribe_html_uncached`.

    Text extraction and HTML rendering of one export request share this memo.
    """
    return _artifact_field_for_request(
        "artifact:scribe-html:",
        (payload.get("document"), payload.get("content_html")),
        lambda: _artifact_scribe_html_uncached(payload),
    )


def _artifact_script_text_uncached(payload: Dict[str, Any]) -> str:
    """Return the readable source of a plexiscript payload."""
    content = payload.get("content")
    if isinstance(content, str) and content:
        return content
    source = _json_loads(payload.get("source"))
    if isinstance(source, dict):
        for key in ("content", "source", "text"):
            if isinstance(source.get(key), str):
                return source[key]
    if isinstance(source, str):
        return source
    return ""


def _artifact_script_text(payload: Dict[str, Any]) -> str:
    """Cache-backed view of :func:`_artifact_script_text_uncached`."""
    return _artifact_field_for_request(
        "artifact:script-text:",
        (payload.get("content"), payload.get("source")),
        lambda: _artifact_script_text_uncached(payload),
    )


def _artifact_board_text_uncached(payload: Dict[str, Any]) -> str:
    """Return readable text from a whiteboard payload's ``board`` JSON."""
    board = _json_loads(payload.get("board"))
    if not isinstance(board, dict):
        return ""
    parts: List[str] = []
    for element in board.get("text_elements") or []:
        if isinstance(element, dict) and element.get("text"):
            parts.append(str(element["text"]))
    for shape in board.get("shapes") or []:
        if isinstance(shape, dict):
            for key in ("label", "text", "title"):
                if shape.get(key):
                    parts.append(str(shape[key]))
                    break
    for frame in board.get("frames") or []:
        if isinstance(frame, dict) and frame.get("name"):
            parts.append(str(frame["name"]))
    return "\n".join(parts)


def _artifact_board_text(payload: Dict[str, Any]) -> str:
    """Cache-backed view of :func:`_artifact_board_text_uncached`."""
    return _artifact_field_for_request(
        "artifact:board-text:",
        (payload.get("board"),),
        lambda: _artifact_board_text_uncached(payload),
    )


def _strip_html_tags(value: str) -> str:
    """Replace complete ``<...>`` tags with a space in one linear pass.

    ``re.sub(r"<[^>]+>", " ", value)`` is quadratic on a run of unclosed
    ``<``: every start position rescans the whole remainder hunting for
    ``>`` and backtracks one character at a time. A hostile PlexiScribe
    ``content_html`` is exactly such a run (it is user-authored and reaches
    the synchronous export route unfiltered), and 32 KB already burned ~1.4 s
    while artifacts may be megabytes. Scanning with ``str.find`` resumes
    after every match, so each character is visited a constant number of
    times.

    Semantics are identical to the regex: the shortest span from a ``<`` to a
    later ``>`` with at least one character in between becomes a space, and a
    ``<`` with no complete tag after it stays literal.
    """
    out: List[str] = []
    pos = 0
    length = len(value)
    while pos < length:
        start = value.find("<", pos)
        if start < 0:
            out.append(value[pos:])
            break
        end = value.find(">", start + 1)
        if end < 0:
            out.append(value[pos:])
            break
        if end == start + 1:
            # "<>" has an empty body, which "<[^>]+>" never matches.
            out.append(value[pos : start + 1])
            pos = start + 1
            continue
        out.append(value[pos:start])
        out.append(" ")
        pos = end + 1
    return "".join(out)


def _strip_html_markup(value: str) -> str:
    """Convert HTML to plain text (tags removed, entities decoded)."""
    text = _strip_html_tags(value or "")
    text = _html.unescape(text).replace("\xa0", " ")
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def _artifact_export_text(
    artifact_type_value: str, payload: Dict[str, Any], summary: Optional[str]
) -> str:
    """Extract human-readable text for any artifact payload shape."""
    if artifact_type_value == "plexiscribe":
        return _strip_html_markup(_artifact_scribe_html(payload)) or (summary or "")
    if artifact_type_value == "plexiscript":
        return _artifact_script_text(payload)
    if artifact_type_value == "whiteboard":
        return _artifact_board_text(payload) or (summary or "")
    return str(payload.get("content") or payload.get("text") or summary or "")


def _artifact_native_bytes(value: Any) -> bytes:
    """Serialize a native-format export value that may be str, dict, or None."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace")
    if value is None:
        return b"{}"
    return json.dumps(value, ensure_ascii=False).encode("utf-8", "replace")


# === Export document renderers =============================================


def _artifact_export_html(
    artifact: Any, artifact_type_value: str, payload: Dict[str, Any]
) -> str:
    """Render a standalone HTML export document."""
    if artifact_type_value == "plexiscribe":
        # Rich text is user-authored: sanitize it through the allowlist so
        # scripts/handlers/dangerous URLs cannot ship inside the download.
        body = sanitize_rich_html(_artifact_scribe_html(payload))
    elif artifact_type_value == "plexiscript":
        body = "<pre>" + _html.escape(_artifact_script_text(payload)) + "</pre>"
    elif artifact_type_value == "whiteboard":
        body = "<pre>" + _html.escape(_artifact_board_text(payload)) + "</pre>"
    else:
        body = _html.escape(str(payload.get("content") or payload.get("text") or ""))
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>{_html.escape(artifact.title or '')}</title></head>"
        f"<body><h1>{_html.escape(artifact.title or '')}</h1>{body}</body></html>"
    )


def _artifact_export_markdown(artifact: Any, text: str) -> str:
    """Render a Markdown export document."""
    title = _html.escape(artifact.title or "")
    summary = _html.escape(artifact.summary or "")
    if artifact.artifact_type.value == "plexiscript":
        body = "```\n" + text + "\n```"
    else:
        body = text
    return f"# {title}\n\n{summary}\n\n{body}\n"


def _latin1_safe(value: str) -> str:
    """Force text into latin-1 so PDF core fonts never raise on non-ASCII."""
    return value.encode("latin-1", "replace").decode("latin-1")


# PDF layout constants (points). ``reportlab`` is used rather than fpdf2: fpdf2
# is LGPL-3.0-only and these renderers ship inside distributed builds.
_PDF_MARGIN = 40.0
_PDF_TITLE_SIZE = 15.0
_PDF_BODY_SIZE = 10.0
_PDF_FONT = "Helvetica"

# reportlab retains every page in memory and writes the file in one go on
# ``save()``, so the assembled document -- not the DEFLATE'd output -- is what
# a hostile export can blow up. One drawn line costs its text plus a page
# content operator and its share of the page structure: measured on this
# renderer, a page of one-character lines retains ~8 KB, i.e. ~140 bytes per
# line at ~60 lines/page. Charge a conservative floor per line (long lines add
# their own UTF-8 length) so the in-memory document stays inside the same
# export byte budget the route applies to the download.
_PDF_LINE_OVERHEAD_BYTES = 160


class _PdfAssemblyBudget:
    """Byte budget for the PDF document reportlab assembles in memory.

    Fails closed with ``ExportTooLarge`` once the retained representation
    exceeds the limit. The final PDF is far smaller than what is retained
    while drawing, so the route's post-render size gate cannot see this
    amplification on its own.
    """

    def __init__(self, max_bytes: Optional[int] = None) -> None:
        self.limit = (
            export_security.MAX_EXPORT_BYTES if max_bytes is None else max_bytes
        )
        self.used = 0

    def charge(self, line: str) -> None:
        self.used += (
            len(line.encode("utf-8", "replace")) + _PDF_LINE_OVERHEAD_BYTES
        )
        if self.used > self.limit:
            raise export_security.ExportTooLarge(
                f"PDF document exceeds the {self.limit} byte export limit"
            )


def _pdf_wrap(text: str, size: float, max_width: float) -> Iterator[str]:
    """Greedy word wrap at the right margin, preserving blank lines.

    A word wider than the text area (a long URL or an unbroken token) is
    hard-split, so no line can run off the page. Yields lazily: the caller
    draws each line as it arrives, so the whole document is never held as a
    list of wrapped strings.

    The hard split measures one character at a time with cached advances.
    Re-measuring ever-longer prefixes of the remaining token instead made the
    cost grow with the token length for every cut, i.e. cubic in the token
    length overall: a crafted multi-megabyte unbroken token could burn CPU for
    hours before the assembly budget ever saw a line to charge.
    """
    from reportlab.pdfbase.pdfmetrics import stringWidth

    # Helvetica is a non-kerned core font, so its string width is exactly the
    # sum of the per-character advances; caching them keeps the split linear.
    char_widths: Dict[str, float] = {}

    for paragraph in (text or "").split("\n"):
        current = ""
        for word in paragraph.split(" "):
            candidate = word if not current else f"{current} {word}"
            if stringWidth(candidate, _PDF_FONT, size) <= max_width:
                current = candidate
                continue
            if current:
                yield current
                current = ""
            start = 0
            length = len(word)
            while start < length:
                width = 0.0
                end = start
                while end < length:
                    char = word[end]
                    advance = char_widths.get(char)
                    if advance is None:
                        advance = stringWidth(char, _PDF_FONT, size)
                        char_widths[char] = advance
                    if end > start and width + advance > max_width:
                        break
                    width += advance
                    end += 1
                if end >= length:
                    # The remainder fits: let the paragraph's common tail
                    # line carry it, exactly like a word that never split.
                    break
                yield word[start:end]
                start = end
            current = word[start:]
        yield current


def _pdf_draw_lines(
    pdf: Any,
    lines: Iterable[str],
    y: float,
    size: float,
    budget: Optional[_PdfAssemblyBudget] = None,
) -> float:
    """Draw wrapped lines, paginating when the bottom margin is reached.

    Returns the cursor position after the last line so a following block (the
    body, after a wrapped title) continues underneath it instead of overlapping.
    ``budget`` bounds the in-memory document across every block of one export.
    """
    from reportlab.lib.pagesizes import A4

    page_height = A4[1]
    line_height = size + 3.0

    for line in lines:
        if budget is not None:
            budget.charge(line)
        if y <= _PDF_MARGIN:
            pdf.showPage()
            pdf.setFont(_PDF_FONT, size)
            y = page_height - _PDF_MARGIN
        if line:
            pdf.drawString(_PDF_MARGIN, y, line[:4096])
        y -= line_height
    return y


def _artifact_export_pdf(artifact: Any, text: str) -> bytes:
    """Render a PDF export using extracted text (latin-1 safe)."""
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    page_width, page_height = A4
    max_width = page_width - (2 * _PDF_MARGIN)

    buf = BytesIO()
    pdf = canvas.Canvas(buf, pagesize=A4)
    pdf.setTitle(_latin1_safe(artifact.title or "Document")[:200])
    budget = _PdfAssemblyBudget()

    y = page_height - _PDF_MARGIN
    pdf.setFont(_PDF_FONT, _PDF_TITLE_SIZE)
    y = _pdf_draw_lines(
        pdf,
        _pdf_wrap(
            _latin1_safe(artifact.title or "Document"), _PDF_TITLE_SIZE, max_width
        ),
        y,
        _PDF_TITLE_SIZE,
        budget,
    )

    pdf.setFont(_PDF_FONT, _PDF_BODY_SIZE)
    _pdf_draw_lines(
        pdf,
        _pdf_wrap(_latin1_safe(text or ""), _PDF_BODY_SIZE, max_width),
        y - 6.0,
        _PDF_BODY_SIZE,
        budget,
    )

    pdf.save()
    return buf.getvalue()


# === ODT rendering (hand-rolled: odfpy is GPL/LGPL-flagged) ================
#
# An ODF text document is a ZIP containing a stored ``mimetype`` entry, a
# manifest, and XML parts. The export only emits paragraphs, so a dependency
# that ships GPL/LGPL metadata buys nothing here.

_ODF_MIMETYPE = "application/vnd.oasis.opendocument.text"

# Fixed timestamp: keeps exported bytes reproducible instead of embedding the
# export time into the archive headers.
_ODF_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)

# XML 1.0 forbids these control characters outright, even escaped.
_ODF_INVALID_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_ODF_MANIFEST = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<manifest:manifest "
    'xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" '
    'manifest:version="1.2">'
    '<manifest:file-entry manifest:full-path="/" '
    f'manifest:media-type="{_ODF_MIMETYPE}"/>'
    '<manifest:file-entry manifest:full-path="content.xml" '
    'manifest:media-type="text/xml"/>'
    '<manifest:file-entry manifest:full-path="styles.xml" '
    'manifest:media-type="text/xml"/>'
    '<manifest:file-entry manifest:full-path="meta.xml" '
    'manifest:media-type="text/xml"/>'
    "</manifest:manifest>"
)

_ODF_STYLES = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<office:document-styles "
    'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    'xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
    'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" '
    'office:version="1.2">'
    "<office:styles>"
    '<style:default-style style:family="paragraph">'
    '<style:paragraph-properties fo:orphans="2" fo:widows="2"/>'
    "</style:default-style>"
    "</office:styles>"
    "</office:document-styles>"
)


def _odf_text(value: str) -> str:
    """Escape text for XML and drop characters XML 1.0 cannot represent."""
    return _html.escape(_ODF_INVALID_CHARS.sub("", value or ""), quote=False)


def _odf_content_xml(
    title: str, lines: List[str], max_bytes: Optional[int] = None
) -> str:
    """Build the document body: a bold title paragraph, then the text.

    ``max_bytes`` bounds the UTF-8 size of the XML while it is assembled.
    Every input line becomes one ``<text:p>`` paragraph, so a few megabytes
    of newline-heavy text renders tens of megabytes of XML (and hundreds of
    megabytes of transient paragraph objects) while the DEFLATE'd ODT stays
    tiny -- the route's compressed-size gate can never see that blowup. Fail
    closed at the same export ceiling instead, so assembly and any consumer
    inflating the archive are bounded by the configured byte budget.
    """
    limit = export_security.MAX_EXPORT_BYTES if max_bytes is None else max_bytes
    prologue = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<office:document-content "
        'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
        'xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
        'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" '
        'office:version="1.2">'
        "<office:automatic-styles>"
        '<style:style style:name="ExportTitle" style:family="paragraph">'
        '<style:text-properties fo:font-size="16pt" fo:font-weight="bold"/>'
        "</style:style>"
        "</office:automatic-styles>"
        "<office:body><office:text>"
    )
    epilogue = "</office:text></office:body></office:document-content>"
    budget = limit - len(prologue.encode("utf-8")) - len(epilogue.encode("utf-8"))
    if budget < 0:
        raise export_security.ExportTooLarge(
            f"ODT document exceeds the {limit} byte export limit"
        )

    out = StringIO()
    out.write(prologue)
    written = 0

    def _write_paragraph(paragraph: str) -> None:
        nonlocal written
        written += len(paragraph.encode("utf-8"))
        if written > budget:
            raise export_security.ExportTooLarge(
                f"ODT document exceeds the {limit} byte export limit"
            )
        out.write(paragraph)

    _write_paragraph(
        '<text:p text:style-name="ExportTitle">'
        f"{_odf_text(title) or 'Document'}</text:p>"
    )
    _write_paragraph("<text:p/>")
    for line in lines:
        _write_paragraph(f"<text:p>{_odf_text(line)}</text:p>")
    out.write(epilogue)
    return out.getvalue()


def _odf_meta_xml(title: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<office:document-meta "
        'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'office:version="1.2">'
        "<office:meta>"
        f"<dc:title>{_odf_text(title) or 'Document'}</dc:title>"
        '<meta:generator xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0">'
        "Plexichat</meta:generator>"
        "</office:meta>"
        "</office:document-meta>"
    )


def _artifact_export_odt(artifact: Any, text: str) -> bytes:
    """Render an ODT export using extracted text."""
    title = artifact.title or "Document"
    lines = (text or "").split("\n")
    meta_xml = _odf_meta_xml(title)

    # Budget the variable paragraph stream against the same uncompressed
    # export ceiling the route applies to the compressed download, minus
    # every fixed member (and the stored mimetype) shipped alongside it, so
    # the assembled ODF package can never exceed the byte limit either way.
    fixed_members = (
        ("META-INF/manifest.xml", _ODF_MANIFEST),
        ("styles.xml", _ODF_STYLES),
        ("meta.xml", meta_xml),
    )
    content_budget = (
        export_security.MAX_EXPORT_BYTES
        - len(_ODF_MIMETYPE.encode("utf-8"))
        - sum(len(member.encode("utf-8")) for _, member in fixed_members)
    )
    content_xml = _odf_content_xml(title, lines, max_bytes=content_budget)

    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        # ODF requires ``mimetype`` to be the first entry and stored uncompressed
        # so consumers can identify the file without reading the whole archive.
        mimetype = zipfile.ZipInfo("mimetype", date_time=_ODF_ZIP_EPOCH)
        archive.writestr(mimetype, _ODF_MIMETYPE, compress_type=zipfile.ZIP_STORED)
        archive.writestr("META-INF/manifest.xml", _ODF_MANIFEST)
        archive.writestr("content.xml", content_xml)
        archive.writestr("styles.xml", _ODF_STYLES)
        archive.writestr("meta.xml", meta_xml)
    return buf.getvalue()
