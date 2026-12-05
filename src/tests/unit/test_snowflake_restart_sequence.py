"""Regression: a generator recreated for the same node id must not reissue
sequence numbers already served in that millisecond.

A Valkey node id (or an explicitly configured one) is stable across a worker
restart. The old generator reset ``sequence`` to 0 on construction, so a restart
inside a millisecond it had already served minted the exact same IDs again.
"""

import src.utils.encryption.core.snowflake as snowflake_mod
from src.utils.encryption.core.snowflake import SnowflakeGenerator

_MS = 1_700_000_000_000
_WORKER, _DATACENTER = 21, 22


def _generator(monkeypatch, worker=_WORKER, datacenter=_DATACENTER):
    gen = SnowflakeGenerator(worker_id=worker, datacenter_id=datacenter)
    monkeypatch.setattr(gen, "_get_timestamp", lambda: _MS)
    return gen


def test_restart_continues_sequence_in_same_millisecond(monkeypatch):
    snowflake_mod._last_reserved.clear()
    first = _generator(monkeypatch)
    served = [first.generate() for _ in range(3)]

    restarted = _generator(monkeypatch)
    fresh = restarted.generate()

    served_seqs = [first.parse(x)["sequence"] for x in served]
    fresh_seq = restarted.parse(fresh)["sequence"]
    assert restarted.last_timestamp == _MS
    assert fresh_seq > max(served_seqs)
    assert fresh not in served
    assert snowflake_mod._last_reserved[restarted._node_key] == (_MS, 511)


def test_restart_watermark_is_scoped_to_the_node_id(monkeypatch):
    snowflake_mod._last_reserved.clear()
    owner = _generator(monkeypatch, worker=21, datacenter=22)
    owner.generate()

    other = _generator(monkeypatch, worker=20, datacenter=22)
    other_id = other.generate()

    assert other.last_timestamp == _MS
    assert other.parse(other_id)["sequence"] == 0
    assert other._node_key != owner._node_key


def test_future_watermark_does_not_rewind_a_fresh_generator(monkeypatch):
    snowflake_mod._last_reserved.clear()
    node_key = (_DATACENTER << 5) | _WORKER
    # A watermark from a *later* clock must not poison a new process.
    snowflake_mod._last_reserved[node_key] = (_MS + 10**12, 123)
    gen = _generator(monkeypatch)

    assert gen.last_timestamp == -1
    assert gen._reserve_cursor is None
