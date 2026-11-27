"""LocalStorage.get_metadata must stat a media object only once.

Media metadata lookups call this helper on the serving path.  It used to stat
the same object twice: once via ``os.path.isfile`` (the existence gate) and
again via ``os.stat`` (size/timestamps used as the metadata values).
"""

import os

from src.core.media.storage.local import LocalStorage


def test_get_metadata_stats_media_object_once(tmp_path, monkeypatch):
    base = tmp_path / "media"
    base.mkdir()
    (base / "obj.bin").write_bytes(b"hello")
    storage = LocalStorage(str(base))

    target = os.fspath(base / "obj.bin")
    real_stat = os.stat
    stats = []

    def counting_stat(path, *args, **kwargs):
        try:
            p = os.fspath(path)
        except TypeError:
            p = str(path)
        if str(p) == target:
            stats.append(p)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)

    meta = storage.get_metadata("obj.bin")
    assert meta["exists"] is True
    assert meta["size"] == 5

    # A single stat must serve both the existence gate and the size/timestamps.
    assert len(stats) == 1, (
        f"media object was stat'd {len(stats)} times in one get_metadata call; "
        "reuse one stat for existence + metadata"
    )
