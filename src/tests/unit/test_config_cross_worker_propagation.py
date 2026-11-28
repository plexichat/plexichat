"""Runtime config changes must reach every worker instance, not just the writer.

``ConfigLoader`` used to load the config document once in ``__init__`` and
serve that process-local snapshot forever. An admin config write or an
on-disk edit made by another worker (or another node) therefore left rate
limits, feature gates and security flags stale in every other worker for the
whole process lifetime. The loader now checks a (file metadata + shared
epoch) token and reloads from source when it moves; a malformed edit raises
instead of serving a stale verdict. No Valkey and no clock waits: the epoch
is an in-memory stand-in shared by two loader instances.
"""

import os

import pytest

from utils.config import ConfigLoader


class SharedEpoch:
    """In-memory stand-in for the Valkey-backed config epoch."""

    def __init__(self):
        self.value = 0

    def bump(self):
        self.value += 1
        return self.value

    def read(self):
        return self.value

    def version(self):
        return self.value


def _loaders(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("rate_limiting:\n  enabled: true\n")
    epoch = SharedEpoch()
    writer = ConfigLoader(str(path), epoch=epoch, refresh_max_age=0)
    reader = ConfigLoader(str(path), epoch=epoch, refresh_max_age=0)
    return path, writer, reader, epoch


def test_admin_write_on_one_worker_is_visible_on_sibling(tmp_path):
    _path, writer, reader, epoch = _loaders(tmp_path)
    assert reader.get("rate_limiting")["enabled"] is True

    writer.set("rate_limiting", {"enabled": False})

    assert reader.get("rate_limiting")["enabled"] is False
    assert epoch.value == 1


def test_shared_epoch_propagates_without_local_mtime_change(tmp_path):
    # Two nodes keep separate file copies. Hold the reader's file metadata
    # constant so the shared epoch is the only changed version component.
    writer_path = tmp_path / "a.yaml"
    reader_path = tmp_path / "b.yaml"
    writer_path.write_text("flag: old\n")
    reader_path.write_text("flag: old\n")
    old_ns = reader_path.stat().st_mtime_ns
    epoch = SharedEpoch()
    writer = ConfigLoader(str(writer_path), epoch=epoch, refresh_max_age=0)
    reader = ConfigLoader(str(reader_path), epoch=epoch, refresh_max_age=0)
    assert reader.get("flag") == "old"

    reader_path.write_text("flag: new\n")
    os.utime(reader_path, ns=(old_ns, old_ns))
    writer.set("flag", "new")

    assert reader.get("flag") == "new"


def test_malformed_edit_fails_closed_on_sibling(tmp_path):
    path, _writer, reader, _epoch = _loaders(tmp_path)
    assert reader.get("rate_limiting")["enabled"] is True

    path.write_text("rate_limiting: [unterminated\n")

    with pytest.raises(ValueError):
        reader.get("rate_limiting")
