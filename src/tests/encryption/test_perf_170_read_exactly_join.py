"""PERF-170: read_exactly joins accumulated chunks once, not with += in a loop.

The helper used to grow ``result`` with ``result += chunk`` on every read,
reallocating and copying the whole buffer each time. It now appends each
non-empty chunk to a list, tracks the byte count separately, and joins once.
These scalar checks pin byte-identical output and identical read behaviour for
multi-chunk, empty, zero-length and short-input cases. No timing is measured.
"""

import ast
import inspect
import math
import textwrap

import pytest

from src.utils.encryption.file_encryption import read_exactly


class _ChunkedStream:
    """Yield at most ``max_chunk`` bytes per read, recording requested sizes."""

    def __init__(self, data: bytes, max_chunk: int) -> None:
        self._data = data
        self._max_chunk = max_chunk
        self.read_sizes: list[int] = []

    def read(self, n: int) -> bytes:
        self.read_sizes.append(n)
        out = self._data[: min(n, self._max_chunk)]
        self._data = self._data[len(out) :]
        return out


def _old_result_plus_chunk(stream: _ChunkedStream, n: int) -> bytes:
    """Reference build using the original in-loop ``result += chunk``."""
    result = b""
    while len(result) < n:
        chunk = stream.read(n - len(result))
        if not chunk:
            if not result:
                return b""
            raise EOFError(
                f"Unexpected end of stream: got {len(result)} bytes, expected {n}"
            )
        result += chunk
    return result


def test_multi_chunk_output_byte_identical_and_read_count():
    data = bytes(range(256)) * 3  # 768 bytes, order-sensitive content
    chunk = 7
    actual = read_exactly(_ChunkedStream(data, chunk), len(data))
    expected = _old_result_plus_chunk(_ChunkedStream(data, chunk), len(data))
    assert actual == expected
    assert actual == data
    assert len(actual) == 768
    assert len(actual) == len(data)
    stream = _ChunkedStream(data, chunk)
    read_exactly(stream, len(data))
    assert len(stream.read_sizes) == math.ceil(len(data) / chunk)


def test_empty_input_returns_empty_bytes():
    assert read_exactly(_ChunkedStream(b"", 4), 10) == b""
    assert _old_result_plus_chunk(_ChunkedStream(b"", 4), 10) == b""
    stream = _ChunkedStream(b"", 4)
    assert read_exactly(stream, 10) == b""
    assert len(stream.read_sizes) == 1  # one EOF probe, same as before


def test_zero_length_reads_nothing():
    stream = _ChunkedStream(b"abc", 2)
    assert read_exactly(stream, 0) == b""
    assert stream.read_sizes == []


def test_short_input_raises_same_eof_error():
    with pytest.raises(EOFError, match="got 5 bytes, expected 10"):
        read_exactly(_ChunkedStream(b"abcde", 3), 10)
    with pytest.raises(EOFError, match="got 5 bytes, expected 10"):
        _old_result_plus_chunk(_ChunkedStream(b"abcde", 3), 10)


def test_reader_has_no_in_loop_plus_equals_and_joins_once():
    source = textwrap.dedent(inspect.getsource(read_exactly))
    tree = ast.parse(source)
    loops = [n for n in ast.walk(tree) if isinstance(n, (ast.For, ast.While))]
    assert loops, "reader is expected to loop over reads"
    for loop in loops:
        for node in ast.walk(loop):
            assert not (
                isinstance(node, ast.AugAssign)
                and isinstance(node.op, ast.Add)
                and isinstance(node.target, ast.Name)
                and node.target.id in {"result", "chunks", "out", "buffer"}
            ), "in-loop += on the byte accumulator must be replaced with join"
    joins = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "join"
    ]
    assert len(joins) == 1
