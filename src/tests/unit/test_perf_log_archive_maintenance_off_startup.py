"""PERF: old-log compression must not block logger setup (startup path).

``Logger`` zstd-compresses every old dated log on construction. At level 19
that is seconds for a realistic log directory (two 10 MB logs measured ~2.2 s
on the CI host), all of it paid before the server can log its first line and
long before it can serve ``/ready``. The compression and archive pruning now
run on a background thread that ``wait_for_archive_maintenance()`` can join,
so startup is not charged for it and the archives are still produced.

The assertion is thread identity, not wall-clock: on pre-fix HEAD the
compression runs inline on the caller's thread, while the fix can only ever
run it on the maintenance thread -- no timing tolerance involved.
"""

import threading

import pytest

from src.tests._conftest import logger_isolation as li
import utils.logger as logger
from utils.logger import Logger

pytestmark = pytest.mark.unit


def _write_log(path, kilobytes: int = 1024) -> None:
    line = "2026-01-01 00:00:00,000 - INFO - " + "x" * 96 + "\n"
    with open(path, "w", encoding="utf-8") as handle:
        for _ in range(kilobytes * 1024 // len(line)):
            handle.write(line)


def test_old_log_compression_runs_off_the_startup_path(tmp_path, monkeypatch):
    old_log = tmp_path / "app_2026-01-01.log"
    _write_log(old_log)

    caller = threading.current_thread()
    compression_threads = []
    original = Logger._compress_old_logs

    def spy(self):
        compression_threads.append(threading.current_thread())
        return original(self)

    monkeypatch.setattr(Logger, "_compress_old_logs", spy)

    with li.isolated_logger(log_dir=str(tmp_path), level="ERROR"):
        instance = logger._logger_instance
        thread = getattr(instance, "_archive_thread", None)
        if thread is not None:
            thread.join(timeout=60)

    assert compression_threads, "old logs were never compressed"
    assert all(t is not caller for t in compression_threads), (
        "old-log compression ran synchronously inside logger.setup()"
    )
    # Behaviour is preserved: the archive exists and the source is gone.
    assert not old_log.exists()
    assert list(tmp_path.glob("*.log.zst"))


def test_archive_maintenance_is_not_started_when_zip_logs_is_disabled(tmp_path):
    with li.isolated_logger(log_dir=str(tmp_path), level="ERROR", zip_logs=False):
        instance = logger._logger_instance
        assert getattr(instance, "_archive_thread", None) is None
