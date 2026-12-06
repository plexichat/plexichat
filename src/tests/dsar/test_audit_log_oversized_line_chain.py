"""Regression: the DSAR audit chain must survive a single JSON line > 64 KiB.

``_read_last_hash_from_handle`` used to read a fixed 64 KiB tail. An entry
whose JSON line exceeded that window was parsed as a partial line, raised,
and silently fell back to the genesis hash. The *next* append then stored
``prev_hash='0'*64`` instead of the real checksum, breaking ``verify_chain``.
This mirrors the bounded chunked backward scan that fixed deletion_log
(N1397), preserving bounded cost, fail-closed semantics and byte-identical
output for normal lines.
"""

import pytest

from src.core.dsar.audit_log import DSARLog


class _CountingHandle:
    """Wrap a real text handle and count ``read()`` calls."""

    def __init__(self, handle):
        self._handle = handle
        self.reads = 0

    def seek(self, *args):
        return self._handle.seek(*args)

    def tell(self):
        return self._handle.tell()

    def read(self, size=-1):
        self.reads += 1
        return self._handle.read(size)


def _keyed_log(tmp_path):
    return DSARLog(
        file_path=str(tmp_path / "chain.jsonl"),
        chain_key="unit-test-key",
        chain_key_id="k1",
    )


def test_oversized_line_keeps_hmac_chain_intact(tmp_path):
    """A >64 KiB entry must not sever the HMAC chain on the next append."""
    log = _keyed_log(tmp_path)
    # ``action`` is not passed through redact_secrets (which truncates long
    # metadata strings), so it can produce a genuinely >64 KiB JSON line.
    huge = log.log_event(1, "x" * 70_000, "user-1")
    following = log.log_event(1, "export_generated", "user-2")
    assert huge and following

    with open(log.file_path, "rb") as fh:
        first_line = fh.readline()
    assert len(first_line) > 64 * 1024

    assert log.verify_chain() == (True, 2, None)


@pytest.mark.parametrize("pad", [20_000, 70_000])
def test_oversized_line_tail_read_is_bounded_and_correct(tmp_path, pad):
    """The tail read is linear in the final line, never one read per char."""
    log = _keyed_log(tmp_path)
    last = log.log_event(1, "y" * pad, "u")
    assert last

    with open(log.file_path, encoding="utf-8") as handle:
        counted = _CountingHandle(handle)
        assert log._read_last_hash_from_handle(counted) == last

    assert counted.reads <= 4, (
        f"tail read used {counted.reads} read() calls for a {pad}-char entry; "
        "expected a bounded chunked backward scan"
    )
