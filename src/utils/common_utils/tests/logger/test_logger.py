import os
import time
import logging
import zipfile
import pytest
import zstandard
from datetime import datetime, timedelta

from utils.logger import Logger

TEMP_LOG_DIR = os.path.abspath("temp/logs")


def _cleanup_global_app_logger():
    """Close and detach handlers/filters on the shared AppLogger singleton.

    ``Logger._setup_logger`` always reuses ``logging.getLogger("AppLogger")``,
    so without cleanup every ``Logger(...)`` constructed in a test leaks file
    handlers (and accumulates ``SanitizingFilter`` instances) into the next
    test. Under pytest-xdist this also keeps file descriptors pointed at log
    directories that a later teardown has already removed.
    """
    app_logger = logging.getLogger("AppLogger")
    for handler in app_logger.handlers[:]:
        try:
            handler.close()
        except (OSError, RuntimeError, ValueError):
            pass
        app_logger.removeHandler(handler)
    for filt in app_logger.filters[:]:
        if filt.__class__.__name__ == "SanitizingFilter":
            app_logger.removeFilter(filt)


@pytest.fixture
def clean_log_dir(tmp_path, monkeypatch):
    """Provide an isolated log directory per test (xdist-safe).

    Historically this fixture wiped a single CWD-relative ``temp/logs``
    directory shared by every test worker, so parallel runs deleted each
    other's files mid-test. It now points the module-global ``TEMP_LOG_DIR``
    at a pytest-provided ``tmp_path`` (unique per test and per worker) via
    ``monkeypatch``, so existing test bodies keep working unchanged.
    """
    import sys

    log_dir = str(tmp_path / "logs")
    monkeypatch.setattr(sys.modules[__name__], "TEMP_LOG_DIR", log_dir)
    yield log_dir
    _cleanup_global_app_logger()


def cleanup_logger(logger):
    """Helper to cleanup logger handlers."""
    if hasattr(logger, "handlers"):
        for handler in logger.handlers[:]:
            try:
                handler.close()
            except (OSError, RuntimeError, ValueError):
                pass
            logger.removeHandler(handler)
    if hasattr(logger, "filters"):
        for filt in logger.filters[:]:
            if filt.__class__.__name__ == "SanitizingFilter":
                logger.removeFilter(filt)


def _read_zstd_text(path):
    with open(path, "rb") as raw:
        with zstandard.ZstdDecompressor().stream_reader(raw) as reader:
            return reader.read().decode()


def _write_zstd_archive(path, content):
    with open(path, "wb") as raw:
        with zstandard.ZstdCompressor().stream_writer(raw, closefd=False) as writer:
            writer.write(content.encode())


class TestBasicLoggerCreation:
    """Tests for basic logger creation and initialization."""

    def test_logger_creation(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        assert os.path.exists(TEMP_LOG_DIR)
        assert logger.level == logging.INFO

        logger.info("Test message")
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert any(f.endswith(".log") for f in files)
        assert "latest.log" in files

    def test_custom_log_level(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, level=logging.DEBUG)
        logger = logger_manager.get_logger()

        assert logger.level == logging.DEBUG
        cleanup_logger(logger)

    def test_warning_level(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, level=logging.WARNING)
        logger = logger_manager.get_logger()

        assert logger.level == logging.WARNING
        cleanup_logger(logger)

    def test_error_level(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, level=logging.ERROR)
        logger = logger_manager.get_logger()

        assert logger.level == logging.ERROR
        cleanup_logger(logger)

    def test_critical_level(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, level=logging.CRITICAL)
        logger = logger_manager.get_logger()

        assert logger.level == logging.CRITICAL
        cleanup_logger(logger)


class TestLogContent:
    """Tests for log content and message writing."""

    def test_log_content(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        msg = "Unique message content"
        logger.info(msg)
        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert msg in content

    def test_multiple_log_messages(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        messages = ["Message 1", "Message 2", "Message 3"]
        for msg in messages:
            logger.info(msg)

        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            for msg in messages:
                assert msg in content

    def test_different_log_levels_content(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, level=logging.DEBUG)
        logger = logger_manager.get_logger()

        logger.debug("Debug message")
        logger.info("Info message")
        logger.warning("Warning message")
        logger.error("Error message")
        logger.critical("Critical message")

        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert "Debug message" in content
            assert "Info message" in content
            assert "Warning message" in content
            assert "Error message" in content
            assert "Critical message" in content

    def test_log_format_includes_level(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        logger.info("Test info")
        logger.error("Test error")

        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert "INFO" in content
            assert "ERROR" in content

    def test_log_format_includes_timestamp(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        logger.info("Timestamped message")
        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert "-" in content


class TestDualFileHandler:
    """Tests for the DualFileHandler functionality."""

    def test_dual_file_handler_writes_to_both_files(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        msg = "Test dual write"
        logger.info(msg)
        cleanup_logger(logger)

        dated_log = logger_manager.get_current_log_path()
        latest_log = logger_manager.get_latest_log_path()

        with open(dated_log, "r") as f:
            assert msg in f.read()

        with open(latest_log, "r") as f:
            assert msg in f.read()

    def test_latest_log_cleared_on_startup(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)
        latest_path = os.path.join(TEMP_LOG_DIR, "latest.log")

        with open(latest_path, "w") as f:
            f.write("Old content that should be removed")

        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()
        logger.info("New message")
        cleanup_logger(logger)

        with open(latest_path, "r") as f:
            content = f.read()
            assert "Old content" not in content
            assert "New message" in content

    def test_dual_handler_with_rotation(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, max_bytes=100, rotate=True)
        logger = logger_manager.get_logger()

        for i in range(10):
            logger.info("A" * 50)

        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        log_files = [f for f in files if ".log" in f]
        assert len(log_files) >= 2

    def test_dual_handler_without_rotation(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, rotate=False)
        logger = logger_manager.get_logger()

        for i in range(100):
            logger.info("No rotation test")

        cleanup_logger(logger)

        dated_log = logger_manager.get_current_log_path()
        assert os.path.exists(dated_log)


class TestLogCompression:
    """Tests for zstd compression of old log files."""

    def test_log_compression(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)
        with open(os.path.join(TEMP_LOG_DIR, "old.log"), "w") as f:
            f.write("old logs")

        logger_manager = Logger(log_dir=TEMP_LOG_DIR, zip_logs=True)
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "old.log.zst" in files
        assert "old.log" not in files
        assert not any(name.endswith(".zip") for name in files)

        with open(os.path.join(TEMP_LOG_DIR, "old.log.zst"), "rb") as f:
            frame = zstandard.get_frame_parameters(f.read())
        assert frame.window_size == 1 << 24
        assert frame.content_size == (1 << 64) - 1

    def test_zip_logs_disabled(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)
        with open(os.path.join(TEMP_LOG_DIR, "old.log"), "w") as f:
            f.write("old logs")

        logger_manager = Logger(log_dir=TEMP_LOG_DIR, zip_logs=False)
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "old.log" in files
        assert "old.log.zst" not in files

    def test_compress_multiple_logs(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)
        for i in range(3):
            with open(os.path.join(TEMP_LOG_DIR, f"old{i}.log"), "w") as f:
                f.write(f"old log {i}")

        logger_manager = Logger(log_dir=TEMP_LOG_DIR, zip_logs=True)
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        archive_files = [f for f in files if f.endswith(".log.zst")]
        assert len(archive_files) == 3

    def test_latest_log_not_compressed(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)
        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "w") as f:
            f.write("latest should not be compressed")
        with open(os.path.join(TEMP_LOG_DIR, "old.log"), "w") as f:
            f.write("old should be compressed")

        logger_manager = Logger(log_dir=TEMP_LOG_DIR, zip_logs=True)
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "latest.log" in files
        assert "latest.log.zst" not in files
        assert "old.log.zst" in files

    def test_compressed_content_preserved(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)
        original_content = "This is the original log content"
        with open(os.path.join(TEMP_LOG_DIR, "old.log"), "w") as f:
            f.write(original_content)

        logger_manager = Logger(log_dir=TEMP_LOG_DIR, zip_logs=True)
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        archive_path = os.path.join(TEMP_LOG_DIR, "old.log.zst")
        assert _read_zstd_text(archive_path) == original_content


class TestOldArchiveCleanup:
    """Tests for compressed log archive cleanup functionality."""

    def test_cleanup_old_archives(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)

        old_archive = os.path.join(TEMP_LOG_DIR, "very_old.log.zst")
        _write_zstd_archive(old_archive, "old content")

        old_time = (datetime.now() - timedelta(days=40)).timestamp()
        os.utime(old_archive, (old_time, old_time))

        logger_manager = Logger(
            log_dir=TEMP_LOG_DIR, zip_logs=True, max_zip_age_days=30
        )
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "very_old.log.zst" not in files

    def test_keep_recent_archives(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)

        recent_archive = os.path.join(TEMP_LOG_DIR, "recent.log.zst")
        _write_zstd_archive(recent_archive, "recent content")

        logger_manager = Logger(
            log_dir=TEMP_LOG_DIR, zip_logs=True, max_zip_age_days=30
        )
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "recent.log.zst" in files

    def test_no_cleanup_when_max_age_none(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)

        old_archive = os.path.join(TEMP_LOG_DIR, "ancient.log.zst")
        _write_zstd_archive(old_archive, "ancient content")

        old_time = (datetime.now() - timedelta(days=365)).timestamp()
        os.utime(old_archive, (old_time, old_time))

        logger_manager = Logger(
            log_dir=TEMP_LOG_DIR, zip_logs=True, max_zip_age_days=None
        )
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "ancient.log.zst" in files

    def test_legacy_zip_archives_still_cleaned(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)

        old_zip = os.path.join(TEMP_LOG_DIR, "legacy.log.zip")
        with zipfile.ZipFile(old_zip, "w") as zipf:
            zipf.writestr("legacy.log", "old content")

        old_time = (datetime.now() - timedelta(days=40)).timestamp()
        os.utime(old_zip, (old_time, old_time))

        logger_manager = Logger(
            log_dir=TEMP_LOG_DIR, zip_logs=True, max_zip_age_days=30
        )
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "legacy.log.zip" not in files


class TestCustomLogFormat:
    """Tests for custom log name formatting."""

    def test_custom_format(self, clean_log_dir):
        fmt = "test_%Y.log"
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, log_name_format=fmt)
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        current_year = time.strftime("%Y")
        expected = f"test_{current_year}.log"
        assert expected in files

    def test_date_format(self, clean_log_dir):
        fmt = "app_%Y-%m-%d.log"
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, log_name_format=fmt)
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        today = datetime.now().strftime("%Y-%m-%d")
        expected = f"app_{today}.log"
        assert expected in files

    def test_collision_handling(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)

        fmt = "static.log"
        existing_file = os.path.join(TEMP_LOG_DIR, "static.log")
        with open(existing_file, "w") as f:
            f.write("existing")

        logger_manager = Logger(
            log_dir=TEMP_LOG_DIR, log_name_format=fmt, zip_logs=False
        )
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        assert "static.log" in files
        assert "static_1.log" in files


class TestRotation:
    """Tests for log rotation functionality."""

    def test_rotation(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, max_bytes=100, rotate=True)
        logger = logger_manager.get_logger()

        for _ in range(10):
            logger.info("A" * 50)

        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        log_files = [f for f in files if ".log" in f and "latest" not in f]
        assert len(log_files) >= 1

    def test_backup_count(self, clean_log_dir):
        logger_manager = Logger(
            log_dir=TEMP_LOG_DIR, max_bytes=100, backup_count=3, rotate=True
        )
        logger = logger_manager.get_logger()

        for _ in range(50):
            logger.info("X" * 50)

        cleanup_logger(logger)

        files = os.listdir(TEMP_LOG_DIR)
        log_files = [f for f in files if ".log" in f]
        assert len(log_files) <= 6

    def test_no_rotation_large_file(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR, rotate=False)
        logger = logger_manager.get_logger()

        for _ in range(100):
            logger.info("Large message without rotation " * 10)

        cleanup_logger(logger)

        dated_log = logger_manager.get_current_log_path()
        assert os.path.exists(dated_log)
        assert os.path.getsize(dated_log) > 1000


class TestGetMethods:
    """Tests for getter methods."""

    def test_get_logger(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        assert isinstance(logger, logging.Logger)
        assert logger.name == "AppLogger"
        cleanup_logger(logger)

    def test_get_logs(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)

        with open(os.path.join(TEMP_LOG_DIR, "old1.log"), "w") as f:
            f.write("log1")
        with open(os.path.join(TEMP_LOG_DIR, "old2.log"), "w") as f:
            f.write("log2")

        logger_manager = Logger(log_dir=TEMP_LOG_DIR, zip_logs=True)
        logger_manager.wait_for_archive_maintenance()
        logger = logger_manager.get_logger()
        cleanup_logger(logger)

        logs = logger_manager.get_logs()
        compressed_files = [f for f in logs if f.endswith(".log.zst")]
        log_files = [f for f in logs if f.endswith(".log")]

        assert len(compressed_files) == 2
        assert len(log_files) >= 1

    def test_get_current_log_path(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        path = logger_manager.get_current_log_path()
        assert os.path.exists(path)
        assert path.endswith(".log")
        assert "latest" not in path
        cleanup_logger(logger)

    def test_get_latest_log_path(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        path = logger_manager.get_latest_log_path()
        assert path == os.path.join(TEMP_LOG_DIR, "latest.log")
        cleanup_logger(logger)


class TestSecurityLogInjection:
    """Security tests for log injection attacks."""

    def test_newline_injection_attempt(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        malicious_msg = "User login\nFAKE ERROR: System compromised"
        logger.info(malicious_msg)
        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            # The file sink renders C0 controls as visible ``\xNN`` escapes, so
            # the injected newline cannot start a second, forged log line. Pin
            # both halves: the text survives, the line break does not.
            assert "User login\\x0aFAKE ERROR: System compromised" in content
            assert not any(
                line.startswith("FAKE ERROR") for line in content.splitlines()
            )

    def test_carriage_return_injection(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        malicious_msg = "Normal log\rERROR: Fake error message"
        logger.info(malicious_msg)
        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert "Normal log" in content

    def test_format_string_injection(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        malicious_msg = "User: %s%s%s%s"
        logger.info(malicious_msg)
        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert malicious_msg in content

    def test_xss_in_log_messages(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        xss_attempts = [
            "<script>alert('xss')</script>",
            "javascript:alert(1)",
            "<img src=x onerror=alert(1)>",
            "<iframe src='evil.com'></iframe>",
        ]

        for attempt in xss_attempts:
            logger.info(f"User input: {attempt}")

        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            for attempt in xss_attempts:
                assert attempt in content

    def test_sql_injection_in_logs(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        sql_attempts = [
            "'; DROP TABLE users; --",
            "1' OR '1'='1",
            "admin'--",
            "UNION SELECT * FROM passwords",
        ]

        for attempt in sql_attempts:
            logger.warning(f"SQL injection attempt detected: {attempt}")

        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            for attempt in sql_attempts:
                assert attempt in content

    def test_path_traversal_in_logs(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        path_attempts = [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32",
            "/etc/shadow",
            "C:\\Windows\\System32\\config\\SAM",
        ]

        for attempt in path_attempts:
            logger.error(f"Path traversal attempt: {attempt}")

        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            for attempt in path_attempts:
                assert attempt in content

    def test_unicode_and_special_chars(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        special_msgs = [
            "Unicode: 你好世界",
            "Emoji: 🔒🔐🛡️",
            "Special: !@#$%^&*()",
            "Quotes: \"'`",
            "Null byte: \x00",
        ]

        for msg in special_msgs:
            logger.info(msg)

        cleanup_logger(logger)

        assert os.path.exists(os.path.join(TEMP_LOG_DIR, "latest.log"))

    def test_very_long_log_message(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        long_msg = "A" * 100000
        logger.info(long_msg)
        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert long_msg in content

    def test_rapid_logging(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        for i in range(1000):
            logger.info(f"Rapid log message {i}")

        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            lines = f.readlines()
            assert len(lines) >= 1000


class TestEdgeCases:
    """Tests for edge cases and error conditions."""

    def test_log_dir_already_exists(self, clean_log_dir):
        os.makedirs(TEMP_LOG_DIR)

        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        assert os.path.exists(TEMP_LOG_DIR)
        cleanup_logger(logger)

    def test_concurrent_logger_instances(self, clean_log_dir):
        logger_manager1 = Logger(log_dir=TEMP_LOG_DIR)
        logger1 = logger_manager1.get_logger()

        logger_manager2 = Logger(log_dir=TEMP_LOG_DIR)
        logger2 = logger_manager2.get_logger()

        logger1.info("From logger 1")
        logger2.info("From logger 2")

        cleanup_logger(logger1)
        cleanup_logger(logger2)

    def test_empty_log_message(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        logger.info("")
        cleanup_logger(logger)

        with open(os.path.join(TEMP_LOG_DIR, "latest.log"), "r") as f:
            content = f.read()
            assert "INFO" in content

    def test_handler_cleanup(self, clean_log_dir):
        logger_manager = Logger(log_dir=TEMP_LOG_DIR)
        logger = logger_manager.get_logger()

        initial_handler_count = len(logger.handlers)
        assert initial_handler_count > 0

        cleanup_logger(logger)
        assert len(logger.handlers) == 0
