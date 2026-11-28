"""Shared config epoch must never move backwards.

``ConfigLoader`` folds ``SharedConfigEpoch.version()`` into its source token,
so a version that regresses makes a worker treat a stale document as fresh and
re-apply old config. ``SharedConfigEpoch.version()`` already refuses a backwards
shared read, but ``bump()`` used to adopt whatever the backend returned -- even
an older epoch (Valkey restart/FLUSHDB, a stale replica read). It now clamps to
the high-water mark so the version is monotonic and fails closed on a backwards
epoch. Two in-process instances share one in-memory counter; no Valkey, no
clock waits.
"""

from utils.config import SharedConfigEpoch


class SharedCounter:
    """In-memory stand-in for the Valkey-backed shared epoch counter."""

    def __init__(self):
        self.value = 0

    def bump(self):
        self.value += 1
        return self.value

    def read(self):
        return self.value


def _instances(counter):
    # ttl_seconds=0 disables the local mirror so version() always reads the
    # backend; no sleeping or clock manipulation is needed.
    return (
        SharedConfigEpoch(backend=counter, ttl_seconds=0),
        SharedConfigEpoch(backend=counter, ttl_seconds=0),
    )


def test_bump_ignores_backwards_shared_epoch():
    counter = SharedCounter()
    worker, _sibling = _instances(counter)

    for _ in range(5):
        worker.bump()                       # shared high-water advances to 5
    high_water = worker.version()           # 5 shared + 5 local == 10

    # Simulate the shared counter being reset to an older epoch while this
    # instance still remembers the higher water mark.
    counter.value = 0
    bumped = worker.bump()                  # backend now returns 1

    assert bumped > high_water              # no regression in the version
    assert worker.version() >= high_water
    assert worker._shared == 5              # guard retained the higher mark


def test_two_instances_never_regress_on_stale_backend():
    counter = SharedCounter()
    writer, reader = _instances(counter)

    for _ in range(5):
        writer.bump()
    reader.version()                        # reader mirrors shared high-water 5
    before = reader.version()               # 5

    # A config write on the reader, but the shared counter was reset in the
    # meantime so bump() sees an epoch older than the one reader already holds.
    counter.value = 0
    bumped = reader.bump()                  # backend returns 1

    assert bumped > before                  # without the guard this is 1+1 == 2
    assert reader.version() >= before
    assert reader._shared == 5
