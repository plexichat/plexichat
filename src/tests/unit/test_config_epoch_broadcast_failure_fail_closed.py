"""Cross-worker config invalidation must fail closed when its broadcast fails.

``ConfigLoader.set()`` invalidates the local cache and then bumps the shared
epoch (the accepted local-then-publish ordering). ``SharedConfigEpoch.bump()``
used to swallow every backend exception and return a locally-advanced version,
so an admin config write reported success while sibling workers never saw the
change and kept serving the old document. A publish error is now raised: the
write cannot claim success while peers remain stale.

In-process only: a recording bus stands in for the shared epoch counter. No
Valkey, no sleeps, no wall-clock waits -- scalar/attribute assertions only.
"""

from pathlib import Path

import pytest

from src.utils.common_utils.utils.config.epoch import ConfigEpochBroadcastError
from utils.config import ConfigLoader, SharedConfigEpoch


class RecordingBus:
    """In-memory stand-in for the shared config-epoch bus (one per node)."""

    def __init__(self, *, fail: bool = False) -> None:
        self.value = 0
        self.bumps = 0
        self.fail = fail

    def bump(self) -> int:
        self.bumps += 1
        if self.fail:
            raise RuntimeError("valkey publish failed")
        self.value += 1
        return self.value

    def read(self) -> int:
        return self.value


def _loader(path: Path, epoch):
    return ConfigLoader(str(path), epoch=epoch, refresh_max_age=0)


def test_failed_broadcast_raises_instead_of_returning_local_version():
    bus = RecordingBus(fail=True)
    writer = SharedConfigEpoch(backend=bus, ttl_seconds=0)

    with pytest.raises(ConfigEpochBroadcastError):
        writer.bump()

    assert bus.bumps == 1
    assert writer._local == 0
    assert writer.version() == 0


def test_config_set_surfaces_broadcast_failure(tmp_path):
    bus = RecordingBus(fail=True)
    epoch = SharedConfigEpoch(backend=bus, ttl_seconds=0)
    path = tmp_path / "config.yaml"
    path.write_text("flag: old\n")
    loader = _loader(path, epoch)
    assert loader.get("flag") == "old"

    with pytest.raises(ConfigEpochBroadcastError):
        loader.set("flag", "new")

    assert bus.bumps == 1
    assert epoch._local == 0


def test_successful_broadcast_still_reaches_sibling(tmp_path):
    bus = RecordingBus()
    path = tmp_path / "config.yaml"
    path.write_text("flag: old\n")
    writer = _loader(path, SharedConfigEpoch(backend=bus, ttl_seconds=0))
    reader = _loader(path, SharedConfigEpoch(backend=bus, ttl_seconds=0))
    assert reader.get("flag") == "old"

    writer.set("flag", "new")

    assert bus.bumps == 1
    assert bus.value == 1
    assert reader.get("flag") == "new"
