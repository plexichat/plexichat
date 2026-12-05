"""Regression: proxy response streams must join buffered chunks once.

``ResponseStreamWrapper.read`` used to grow its byte buffer with
``self._buffer += chunk`` for every upstream chunk.  An attribute target keeps
a live reference, so CPython cannot resize in place and every append copies
the whole buffer -- quadratic for a large read.  Chunks must be accumulated
and joined once, preserving the exact bytes, hash, size accounting and the
content-cap error message.
"""

import ast
import hashlib
import inspect
import textwrap

from src.core.media.security.proxy import ResponseStreamWrapper

CHUNK = b"m" * 64
N_CHUNKS = 256


def _chunks(n):
    return (CHUNK for _ in range(n))


def _read_method_ast():
    source = textwrap.dedent(inspect.getsource(ResponseStreamWrapper.read))
    tree = ast.parse(source)
    return next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "read"
    )


def _is_self_buffer(node):
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "_buffer"
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    )


def test_proxy_stream_big_read_joins_once_and_preserves_bytes():
    total = len(CHUNK) * N_CHUNKS
    expected = CHUNK * N_CHUNKS

    stream = ResponseStreamWrapper(_chunks(N_CHUNKS), max_size=total)
    assert stream.read(total) == expected
    assert stream.read(total) == b""
    assert stream.read() == b""
    assert stream.bytes_read == total
    assert stream.hex_digest == hashlib.sha256(expected).hexdigest()

    stepped = ResponseStreamWrapper(_chunks(N_CHUNKS), max_size=total)
    assert b"".join(stepped.read(1000) for _ in range(17)) == expected

    empty = ResponseStreamWrapper(iter([]), max_size=16)
    assert empty.read(8) == b""
    assert empty.read() == b""
    assert empty.bytes_read == 0

    capped = ResponseStreamWrapper(iter([b"abc", b"defgh"]), max_size=5)
    try:
        capped.read(100)
    except ValueError as exc:
        assert str(exc) == "Content exceeds maximum size of 5 bytes"
    else:
        raise AssertionError("oversized proxy body was not rejected")
    assert capped.read(100) == b"abc"

    method = _read_method_ast()
    assert not [
        node
        for node in ast.walk(method)
        if isinstance(node, ast.AugAssign) and _is_self_buffer(node.target)
    ], "read() must not grow self._buffer with += for every chunk"
    joins = [
        node
        for node in ast.walk(method)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
    ]
    assert len(joins) >= 1, "read() must join the accumulated chunks"
