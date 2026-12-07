"""Link-preview metadata parsing stops at the end of ``<head>``.

``LinkPreviewService._parse_metadata`` used to hand the whole decoded document
to ``HTMLParser.feed`` in one call. Preview metadata (OpenGraph, Twitter Card,
``<title>``) lives in the head, so every byte of a multi-hundred-KB body was
walked by the pure-Python parser for nothing: on a 224KB page the full parse
measured ~16-24ms versus ~0.8ms when stopping at ``</head>`` (nice -n 10).

The parser is now fed in bounded slices and stops as soon as it has seen
``</head>``. These tests pin the bound deterministically (characters fed to
``feed``, not wall-clock), plus the behaviour that must survive it: metadata
inside the head still wins, documents without a closing head tag are still
parsed in full, and tags split across a slice boundary are still recognised.
"""

from unittest.mock import Mock, patch

import pytest

from src.core.embeds import link_preview as lp

pytestmark = [pytest.mark.embeds]

URL = "https://example.com/page"


def _service() -> lp.LinkPreviewService:
    db = Mock()
    db.fetch_one.return_value = None
    db.execute.return_value.rowcount = 1
    return lp.LinkPreviewService(db)


def _head_then_body(body_repeats: int = 2000) -> bytes:
    head = (
        b"<html><head><title>Head title</title>"
        b'<meta property="og:title" content="Head OG">'
        b"</head>"
    )
    body = b"<p>body text that carries no preview metadata</p>" * body_repeats
    return head + b"<body>" + body + b"</body></html>"


def test_parser_is_not_fed_the_body():
    """The parser must stop after </head> instead of walking the whole body."""
    service = _service()
    html = _head_then_body()
    head_len = html.index(b"</head>") + len(b"</head>")

    fed = []
    real_feed = lp.MetaTagParser.feed

    def recording_feed(self, data):
        fed.append(data)
        return real_feed(self, data)

    with patch.object(lp.MetaTagParser, "feed", recording_feed):
        meta = service._parse_metadata(html, URL)

    assert meta.title == "Head OG"
    total_fed = sum(len(chunk) for chunk in fed)
    # At most one slice past the closing tag (the slice is checked after it
    # is fed), and nowhere near the full document.
    assert total_fed <= head_len + lp.METADATA_PARSE_CHUNK_CHARS
    assert total_fed < len(html) // 10


def test_metadata_after_head_close_is_ignored():
    """A meta/title in the body cannot override the head's preview data."""
    service = _service()
    html = (
        b"<html><head><title>Head title</title></head>"
        b'<body><meta property="og:title" content="Body OG">'
        b"<title>Body title</title></body></html>"
    )

    meta = service._parse_metadata(html, URL)

    assert meta.title == "Head title"


def test_document_without_head_close_is_still_parsed_in_full():
    """Malformed documents keep the old whole-document behaviour."""
    service = _service()
    html = (
        b"<title>Early title</title>"
        b'<meta property="og:title" content="Later OG">' + b"<p>x</p>" * 5000
    )

    meta = service._parse_metadata(html, URL)

    assert meta.title == "Later OG"


def test_tag_split_across_a_slice_boundary_is_still_parsed():
    """HTMLParser buffers partial tags between feed() calls; slicing must not
    corrupt a tag that straddles a chunk boundary."""
    service = _service()
    prefix = b"<html><head>" + b"<!-- pad -->" * 300
    # A padding run that is not a multiple of the slice size so the meta tag
    # starts near the end of one slice and finishes in the next.
    prefix += b"x" * (
        lp.METADATA_PARSE_CHUNK_CHARS
        - (len(prefix) % lp.METADATA_PARSE_CHUNK_CHARS)
        - 20
    )
    html = (
        prefix
        + b'<meta property="og:description" content="Split across slices">'
        + b"</head>"
    )

    meta = service._parse_metadata(html, URL)

    assert meta.description == "Split across slices"


def test_head_closed_flag_only_flips_on_head_end_tag():
    parser = lp.MetaTagParser()
    parser.feed("<html><head><title>t</title></head><body>")
    assert parser.head_closed is True

    parser = lp.MetaTagParser()
    parser.feed("<html><head><title>t</title>")
    assert parser.head_closed is False
