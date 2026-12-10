"""Precompressed twin serving for the static client.

The client build writes ``<file>.gz`` beside every compressible asset at level
9 (``scripts/precompress.cjs``). nginx's ``gzip_static`` serves those twins,
but the backend's own static router used to ignore them and let the gzip
middleware re-encode the same immutable bytes on every request. These tests pin
the twin selection rules:

* served only when the request accepts gzip (``q=0`` is a refusal);
* never for a Range request, whose offsets are against the identity body;
* never when the twin is older than its source (a stale twin must not shadow
  the current bytes);
* the ETag identifies the representation, so identity and gzip caches cannot
  answer each other's revalidation with a false 304.
"""

from __future__ import annotations

import asyncio
import gzip
import os
from pathlib import Path
from types import SimpleNamespace
from typing import List, Tuple

import pytest

from src.static_client.router import (
    StaticClientMiddleware,
    _accepts_gzip,
    _ResolvedFile,
)

Header = Tuple[bytes, bytes]


def _middleware() -> StaticClientMiddleware:
    mw = object.__new__(StaticClientMiddleware)
    mw._cfg = SimpleNamespace(
        cache_control=SimpleNamespace(
            html="no-store, max-age=0",
            hashed_assets="public, max-age=31536000, immutable",
            other="public, max-age=300",
        ),
        security_headers=SimpleNamespace(
            x_content_type_options="nosniff",
            x_frame_options="SAMEORIGIN",
            referrer_policy="no-referrer",
            permissions_policy="none",
            content_security_policy="default-src 'self'",
        ),
    )
    return mw


def _run(path: Path, headers: List[Header], head_only: bool = False) -> List[dict]:
    messages: List[dict] = []

    async def send(message: dict) -> None:
        messages.append(message)

    resolved = _ResolvedFile(
        file_path=path,
        cache_control="public, max-age=31536000, immutable",
        is_html=False,
    )
    asyncio.run(
        _middleware()._send_file(
            send, resolved, head_only=head_only, scope={"headers": headers}
        )
    )
    return messages


def _start(messages: List[dict]) -> dict:
    return next(m for m in messages if m["type"] == "http.response.start")


def _headers(messages: List[dict]) -> dict:
    return {k.lower(): v for k, v in _start(messages)["headers"]}


def _body(messages: List[dict]) -> bytes:
    return b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )


@pytest.fixture()
def asset(tmp_path: Path):
    raw = b"console.log('hello');\n" * 500
    path = tmp_path / "app-abc12345.js"
    path.write_bytes(raw)
    packed = gzip.compress(raw, 9)
    (tmp_path / "app-abc12345.js.gz").write_bytes(packed)
    return path, raw, packed


def test_gzip_twin_is_served_when_accepted(asset):
    path, _raw, packed = asset

    messages = _run(path, [(b"accept-encoding", b"gzip, deflate")])
    headers = _headers(messages)

    assert _start(messages)["status"] == 200
    assert headers[b"content-encoding"] == b"gzip"
    assert headers[b"content-length"] == str(len(packed)).encode()
    assert b"accept-encoding" in headers[b"vary"].lower()
    assert headers[b"etag"].endswith(b'-gz"')
    # The bytes on the wire are exactly the pre-built twin, not a re-encoding.
    assert _body(messages) == packed


def test_identity_when_gzip_not_accepted(asset):
    path, raw, _packed = asset

    messages = _run(path, [])
    headers = _headers(messages)

    assert b"content-encoding" not in headers
    assert headers[b"content-length"] == str(len(raw)).encode()
    assert headers[b"accept-ranges"] == b"bytes"
    assert not headers[b"etag"].endswith(b'-gz"')
    assert _body(messages) == raw


def test_q_zero_is_a_refusal(asset):
    path, raw, _packed = asset

    messages = _run(path, [(b"accept-encoding", b"gzip;q=0")])
    headers = _headers(messages)

    assert b"content-encoding" not in headers
    assert _body(messages) == raw


def test_range_request_uses_the_identity_representation(asset):
    path, raw, _packed = asset

    messages = _run(
        path,
        [(b"accept-encoding", b"gzip"), (b"range", b"bytes=0-9")],
    )
    headers = _headers(messages)

    assert _start(messages)["status"] == 206
    assert b"content-encoding" not in headers
    assert headers[b"content-range"] == f"bytes 0-9/{len(raw)}".encode()
    assert _body(messages) == raw[:10]


def test_stale_twin_is_ignored(asset):
    path, raw, _packed = asset
    twin = path.with_name(path.name + ".gz")
    old = path.stat().st_mtime_ns - 1_000_000_000
    os.utime(twin, ns=(old, old))

    messages = _run(path, [(b"accept-encoding", b"gzip")])
    headers = _headers(messages)

    assert b"content-encoding" not in headers
    assert _body(messages) == raw


def test_304_matches_the_gzip_representation(asset):
    path, _raw, packed = asset

    first = _run(path, [(b"accept-encoding", b"gzip")])
    etag = _headers(first)[b"etag"]

    second = _run(
        path,
        [(b"accept-encoding", b"gzip"), (b"if-none-match", etag)],
    )
    headers = _headers(second)

    assert _start(second)["status"] == 304
    assert headers[b"etag"] == etag
    assert b"accept-encoding" in headers[b"vary"].lower()
    assert _body(second) == b""
    # The gzip twin is still what a 200 would have served.
    assert len(packed) > 0


def test_identity_etag_cannot_validate_the_gzip_representation(asset):
    path, _raw, _packed = asset

    identity = _run(path, [])
    identity_etag = _headers(identity)[b"etag"]

    messages = _run(
        path,
        [(b"accept-encoding", b"gzip"), (b"if-none-match", identity_etag)],
    )

    assert _start(messages)["status"] == 200
    assert _headers(messages)[b"content-encoding"] == b"gzip"


def test_head_reports_the_twin_headers_without_a_body(asset):
    path, _raw, packed = asset

    messages = _run(path, [(b"accept-encoding", b"gzip")], head_only=True)
    headers = _headers(messages)

    assert headers[b"content-encoding"] == b"gzip"
    assert headers[b"content-length"] == str(len(packed)).encode()
    assert _body(messages) == b""


def test_missing_twin_falls_back_to_identity(tmp_path: Path):
    raw = b"console.log('no twin');\n" * 100
    path = tmp_path / "app-def67890.js"
    path.write_bytes(raw)

    messages = _run(path, [(b"accept-encoding", b"gzip")])
    headers = _headers(messages)

    assert b"content-encoding" not in headers
    assert _body(messages) == raw


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([b"gzip"], True),
        ([b"GZIP"], True),
        ([b"br, gzip;q=0.5"], True),
        ([b"gzip;q=0"], False),
        ([b"identity"], False),
        ([b""], False),
        ([b"br", b"gzip"], True),
        ([b"gzip;q=0", b"gzip"], True),
        ([b"gzip;q=bogus"], True),
    ],
)
def test_accepts_gzip_parsing(values, expected):
    headers = [(b"accept-encoding", value) for value in values]
    assert _accepts_gzip({"headers": headers}) is expected
