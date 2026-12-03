"""Config-derived caches must observe the shared config epoch (cross-worker).

A config change committed on another worker is published through the shared
epoch, not through this worker's file copy.  A cache whose version token only
stats the local file would replay its warm value indefinitely; folding in the
bounded shared epoch makes the change visible and a broker read error fails
closed.  In-process stub backend only -- no Valkey, sleeps or wall-clock waits.
"""

from src.core.config.snapshot import VersionedConfigSnapshot, config_source_version
from src.utils.config import SharedConfigEpoch


class StubBus:
    def __init__(self):
        self.value = 0
        self.reads = 0
        self.fail = False

    def bump(self):
        self.value += 1
        return self.value

    def read(self):
        self.reads += 1
        if self.fail:
            raise RuntimeError("broker read failed")
        return self.value


def _install(monkeypatch, epoch):
    monkeypatch.setattr("utils.config.get_config_epoch", lambda: epoch)


def test_version_tracks_shared_epoch_without_local_file_change(monkeypatch):
    bus = StubBus()
    epoch = SharedConfigEpoch(backend=bus, ttl_seconds=0)
    _install(monkeypatch, epoch)

    before = config_source_version()
    assert config_source_version() == before

    bus.bump()  # sibling worker committed a config change
    after = config_source_version()
    assert before != after
    assert config_source_version() == after


def test_snapshot_rebuilds_on_shared_epoch_bump(monkeypatch):
    bus = StubBus()
    epoch = SharedConfigEpoch(backend=bus, ttl_seconds=0)
    _install(monkeypatch, epoch)
    calls = []

    def loader():
        calls.append(1)
        return len(calls)

    snap = VersionedConfigSnapshot(loader, version_fn=config_source_version)
    assert snap.snapshot() == 1
    assert snap.snapshot() == 1
    assert len(calls) == 1

    bus.bump()
    assert snap.snapshot() == 2
    assert len(calls) == 2


def test_broker_read_error_fails_closed(monkeypatch):
    bus = StubBus()
    epoch = SharedConfigEpoch(backend=bus, ttl_seconds=0)
    _install(monkeypatch, epoch)
    calls = []

    def loader():
        calls.append(1)
        return len(calls)

    snap = VersionedConfigSnapshot(loader, version_fn=config_source_version)
    assert snap.snapshot() == 1
    assert snap.snapshot() == 1
    assert len(calls) == 1

    bus.fail = True
    snap.snapshot()
    assert len(calls) == 2, "warm value must not survive a broker read failure"
    snap.snapshot()
    assert len(calls) == 3, "fails closed for as long as the broker is unreadable"

    bus.fail = False
    snap.snapshot()
    assert len(calls) == 4
    # Recovered broker -> stable version -> no further rebuild.
    snap.snapshot()
    assert len(calls) == 4


def test_shared_epoch_read_is_bounded(monkeypatch):
    now = [0.0]
    bus = StubBus()
    epoch = SharedConfigEpoch(backend=bus, ttl_seconds=1.0, clock=lambda: now[0])
    _install(monkeypatch, epoch)

    config_source_version()
    config_source_version()
    assert bus.reads == 1
    now[0] = 2.0
    config_source_version()
    assert bus.reads == 2
