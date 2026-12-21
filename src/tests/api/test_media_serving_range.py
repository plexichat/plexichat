"""Regression tests for the attachment Range parser (RFC 9110).

``serve_attachment`` used to split ``bytes=-500`` into ``("", "500")`` and,
because the empty start was falsy, serve the FIRST 501 bytes behind a
``Content-Range: bytes 0-500/<size>`` header -- the opposite of the requested
final 500 bytes, which media clients use to fetch the tail (e.g. the moov
atom) of a file. These assertions pin the semantics to the shared reference
parser in ``src.static_client.router._parse_range``: suffix ranges mean the
tail, multi-range/malformed specs are ignored, and a well-formed range that
selects no byte is reported as unsatisfiable so the route can answer 416 with
``Content-Range: bytes */<size>``.
"""

from __future__ import annotations

from src.api.media_serving import _parse_byte_range


def test_suffix_range_serves_the_tail():
    # ``bytes=-500`` means the LAST 500 bytes, not the first 500.
    assert _parse_byte_range("bytes=-500", 10000) == (9500, 9999, True, False)


def test_suffix_longer_than_file_yields_whole_body():
    assert _parse_byte_range("bytes=-500", 400) == (0, 399, True, False)


def test_explicit_range():
    assert _parse_byte_range("bytes=0-499", 10000) == (0, 499, True, False)
    assert _parse_byte_range("bytes=500-999", 10000) == (500, 999, True, False)
    assert _parse_byte_range("bytes=0-0", 1) == (0, 0, True, False)


def test_open_ended_range():
    assert _parse_byte_range("bytes=500-", 10000) == (500, 9999, True, False)


def test_end_clamped_to_file():
    assert _parse_byte_range("bytes=0-99999", 10000) == (0, 9999, True, False)


def test_no_or_foreign_header_serves_full_body():
    assert _parse_byte_range(None, 100) == (0, 99, False, False)
    assert _parse_byte_range("", 100) == (0, 99, False, False)
    assert _parse_byte_range("items=0-5", 100) == (0, 99, False, False)


def test_multi_range_falls_back_to_full_body():
    # Multi-range is unsupported (never a multipart/byteranges response).
    assert _parse_byte_range("bytes=0-1,5-9", 1000) == (0, 999, False, False)


def test_unsatisfiable_range_is_reported():
    # Start at/after EOF, inverted ranges and a zero-length suffix select no
    # byte: the route must answer 416 with ``Content-Range: bytes */size``.
    assert _parse_byte_range("bytes=1000-", 1000) == (0, 999, False, True)
    assert _parse_byte_range("bytes=5-3", 1000) == (0, 999, False, True)
    assert _parse_byte_range("bytes=-0", 1000) == (0, 999, False, True)
    assert _parse_byte_range("bytes=0-", 0) == (0, -1, False, True)


def test_malformed_range_falls_back_to_full_body():
    # A syntactically invalid Range is ignored (RFC 9110 s14.2), not a 416.
    assert _parse_byte_range("bytes=abc", 1000) == (0, 999, False, False)
    assert _parse_byte_range("bytes=--5", 1000) == (0, 999, False, False)


def test_empty_file_stays_full_body():
    assert _parse_byte_range(None, 0) == (0, -1, False, False)
    assert _parse_byte_range("bytes=-100", 0) == (0, -1, False, False)
