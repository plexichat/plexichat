"""Regression: the deletion-log chain tail read must be linear, not O(n^2).

``_read_last_hash_from_handle`` used to build the last JSONL line with
``buffer = char + buffer`` while walking backwards one byte at a time. The
prepend copies the whole accumulated prefix each iteration, so the append
hot path was O(n^2) in the length of the last entry (one syscall *and* one
full string copy per character).

The test is deterministic rather than wall-clock based: it counts ``read()``
calls on the locked handle. The old byte-wise scan issues one read per
character; a bounded tail read issues a constant number regardless of how
long the last entry is. Correctness (the returned checksum must equal the
last appended record's checksum) is asserted alongside the cost bound so a
"fix" that simply stops reading cannot pass.
"""

import pytest

from src.core.auth import deletion_log as dl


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


def _log_with_last_checksum(tmp_path, metadata=None):
    log = dl.DeletionLog(file_path=str(tmp_path / "deletion.jsonl"))
    last = None
    for i in range(3):
        last = log.log_event(
            user_id=i,
            action="account_deleted",
            identifier=f"user-{i}",
            metadata=metadata,
        )
    assert last is not None
    return log, last


@pytest.mark.parametrize("pad", [1_000, 20_000])
def test_tail_read_is_bounded_and_correct(tmp_path, pad):
    """Checksum stays correct while read() cost is independent of line length."""
    log, last_checksum = _log_with_last_checksum(tmp_path, metadata={"note": "x" * pad})

    with open(log.file_path, encoding="utf-8") as handle:
        counted = _CountingHandle(handle)
        assert log._read_last_hash_from_handle(counted) == last_checksum

    # Buggy code: one read() per character of the final line (~pad + 60).
    # Fixed code: a single bounded tail read.
    assert counted.reads <= 2, (
        f"tail read used {counted.reads} read() calls for a {pad}-char entry; "
        "expected a bounded (constant-call) tail read"
    )
