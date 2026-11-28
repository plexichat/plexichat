"""Regression: admin log listing must not follow symlinks out of logs_dir.

``list_logs`` is the metadata source for the admin ``/logs`` endpoint. Its
directory comes from operator config (``media.logs_dir``) and may be shared
with a less-trusted log shipper, so a ``.log`` symlink planted inside it must
not cause a read of a file outside that directory.
"""

from src.core.admin import logs as admin_logs


def _outside_secret(tmp_path):
    outside = tmp_path.parent / f"outside-{tmp_path.name}"
    outside.mkdir(exist_ok=True)
    secret = outside / "secret.log"
    secret.write_text("outside-secret-data", encoding="utf-8")
    return secret


def test_list_logs_skips_symlink_to_outside_file(tmp_path, monkeypatch):
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    secret = _outside_secret(tmp_path)
    (tmp_path / "leak.log").symlink_to(secret)

    assert admin_logs.list_logs() == []


def test_list_logs_skips_symlink_inside_log_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    (tmp_path / "real.log").write_text("ok\n", encoding="utf-8")
    (tmp_path / "alias.log").symlink_to(tmp_path / "real.log")

    assert [row["filename"] for row in admin_logs.list_logs()] == ["real.log"]


def test_list_logs_still_lists_regular_log_files(tmp_path, monkeypatch):
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    (tmp_path / "app.log").write_text(
        "2026-11-28 00:00:00,000 - INFO - ok\n", encoding="utf-8"
    )

    rows = admin_logs.list_logs()
    assert [row["filename"] for row in rows] == ["app.log"]
    assert rows[0]["is_zipped"] is False
