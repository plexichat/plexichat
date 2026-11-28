"""Regression: admin dashboard JS part listing must not follow symlinks.

``_admin_dashboard_js`` feeds ``GET /api/v1/admin/static/dashboard.js``. It
discovers parts by globbing a directory and caches by each part's mtime, so a
symlink entry would let both the metadata read and the content read escape the
bundled dashboard directory. Symlink entries must be skipped.
"""

from src.api.routes.admin import ui as admin_ui


def _prepare(tmp_path, monkeypatch):
    parts = tmp_path / "dashboard"
    parts.mkdir()
    monkeypatch.setattr(admin_ui, "_admin_static_path", lambda *a: parts)
    monkeypatch.setattr(
        admin_ui, "_ADMIN_DASHBOARD_JS_CACHE", {"signature": None, "content": ""}
    )
    return parts


def test_dashboard_parts_skip_symlink_to_outside_file(tmp_path, monkeypatch):
    parts = _prepare(tmp_path, monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "evil.js"
    secret.write_text("OUTSIDE_SECRET_SHOULD_NOT_BE_SERVED", encoding="utf-8")
    (parts / "01-evil.js").symlink_to(secret)

    assert admin_ui._admin_dashboard_js() == ""


def test_dashboard_parts_skip_symlink_inside_directory(tmp_path, monkeypatch):
    parts = _prepare(tmp_path, monkeypatch)
    (parts / "01-real.js").write_text("var real = 1;", encoding="utf-8")
    (parts / "02-alias.js").symlink_to(parts / "01-real.js")

    assert admin_ui._admin_dashboard_js() == "var real = 1;"


def test_dashboard_parts_still_concatenate_regular_files(tmp_path, monkeypatch):
    parts = _prepare(tmp_path, monkeypatch)
    (parts / "01-core.js").write_text("var a = 1;", encoding="utf-8")
    (parts / "02-extra.js").write_text("var b = 2;", encoding="utf-8")

    assert admin_ui._admin_dashboard_js() == "var a = 1;\nvar b = 2;"
