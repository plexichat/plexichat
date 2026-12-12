"""Regression: account erasure must not scrub another subject's DSAR export.

``AccountReaper._purge_dsar_data`` feeds ``dsar_requests.storage_path`` to a
scrub whose legacy local fallback deletes the path verbatim. A row for the
purged user whose object name carries a different request id must not turn
one account's erasure into deletion of another subject's export.
"""

from __future__ import annotations

import pytest

from src.core.auth.reaper import AccountReaper


class _FakeDB:
    def __init__(self, rows):
        self._rows = rows
        self.executed = []

    def fetch_all(self, sql, params=()):
        if "dsar_requests" in sql:
            return self._rows
        return []

    def execute(self, sql, params=()):
        self.executed.append((sql, params))
        return None


class _RecordingManager:
    scrubbed = []

    def __init__(self, db):
        pass

    def _scrub_export_files(self, request):
        _RecordingManager.scrubbed.append(request.get("storage_path"))
        return True


@pytest.fixture
def scrubbed(monkeypatch):
    _RecordingManager.scrubbed = []
    monkeypatch.setattr("src.core.dsar.manager.DSARManager", _RecordingManager)
    return _RecordingManager.scrubbed


def _row(request_id, path, owner):
    return {
        "id": request_id,
        "user_id": owner,
        "storage_path": path,
        "storage_backend": "local",
    }


def test_erasure_refuses_path_bound_to_another_request(scrubbed):
    owner = 930000000000000001
    victim = 930000000000000002
    path = f"dsar/2026/11/dsar_{victim}.json"
    db = _FakeDB([_row(owner, path, owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [], "another subject's export must not be scrubbed"
    assert unswept == [path], "the unsafe path must be reported for an operator"


def test_erasure_refuses_symlink_alias_to_another_subjects_export(scrubbed, tmp_path):
    """Binding must apply to the resolved name, not only the stored name.

    An innocuous in-store link resolving to ``dsar_<victim>.json`` carries
    no id in its stored name, so a stored-name-only check passed it to the
    scrub, whose resolved fallback would delete the victim's export.
    """
    owner = 930000000000000004
    victim = 930000000000000099
    victim_path = tmp_path / "dsar" / "2026" / "11" / f"dsar_{victim}.json"
    victim_path.parent.mkdir(parents=True)
    victim_path.write_text("{}")
    link = tmp_path / "escape.json"
    try:
        link.symlink_to(victim_path)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    db = _FakeDB([_row(owner, str(link), owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [], (
        "another subject's export must not be scrubbed via a symlink alias"
    )
    assert unswept == [str(link)], "the unsafe path must be reported for an operator"
    assert victim_path.exists()


def test_erasure_refuses_own_named_symlink_to_another_subjects_export(
    scrubbed, tmp_path
):
    """An own-id stored name must not launder a resolved victim name.

    ``dsar_<own>.json`` as a symlink to ``dsar_<victim>.json`` passes a
    stored-name binding; only binding the realpath name refuses it.
    """
    owner = 930000000000000005
    victim = 930000000000000098
    victim_path = tmp_path / "dsar" / "2026" / "11" / f"dsar_{victim}.json"
    victim_path.parent.mkdir(parents=True)
    victim_path.write_text("{}")
    link = tmp_path / f"dsar_{owner}.json"
    try:
        link.symlink_to(victim_path)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    db = _FakeDB([_row(owner, str(link), owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [], (
        "another subject's export must not be scrubbed via an own-named symlink"
    )
    assert unswept == [str(link)], "the unsafe path must be reported for an operator"
    assert victim_path.exists()


def _set_export_root(monkeypatch, root):
    """Point ``dsar.local_path`` at ``root`` for one test."""
    import utils.config as config

    cfg = {"dsar": {"local_path": str(root)}}
    monkeypatch.setattr(config, "get", lambda key, default=None: cfg.get(key, default))


def test_erasure_refuses_relative_symlink_alias_to_another_subjects_export(
    scrubbed, tmp_path, monkeypatch
):
    """Relative stored paths must resolve against the export root.

    The normal stored form is backend-relative (``dsar/2026/11/...``), so
    resolving it with a bare ``realpath`` binds the name under the process
    CWD, not inside the export store: an innocuous in-store link resolving
    to ``dsar_<victim>.json`` carried no id in either checked name and was
    passed to the scrub. Mirror the download/expiry helpers, which resolve
    via ``safe_join(export_root, storage_path)``.
    """
    owner = 930000000000000006
    victim = 930000000000000097
    root = tmp_path / "exports" / "dsar"
    _set_export_root(monkeypatch, root)
    victim_path = root / "dsar" / "2026" / "11" / f"dsar_{victim}.json"
    victim_path.parent.mkdir(parents=True)
    victim_path.write_text("{}")
    link = victim_path.parent / "escape.json"
    try:
        link.symlink_to(victim_path)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    rel = "dsar/2026/11/escape.json"
    db = _FakeDB([_row(owner, rel, owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [], (
        "another subject's export must not be scrubbed via a relative symlink alias"
    )
    assert unswept == [rel], "the unsafe path must be reported for an operator"
    assert victim_path.exists()


def test_erasure_refuses_relative_own_named_symlink_to_another_subjects_export(
    scrubbed, tmp_path, monkeypatch
):
    """A relative own-id stored name must not launder a resolved victim name."""
    owner = 930000000000000007
    victim = 930000000000000096
    root = tmp_path / "exports" / "dsar"
    _set_export_root(monkeypatch, root)
    victim_path = root / "dsar" / "2026" / "11" / f"dsar_{victim}.json"
    victim_path.parent.mkdir(parents=True)
    victim_path.write_text("{}")
    link = victim_path.parent / f"dsar_{owner}.json"
    try:
        link.symlink_to(victim_path)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    rel = f"dsar/2026/11/dsar_{owner}.json"
    db = _FakeDB([_row(owner, rel, owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [], (
        "another subject's export must not be scrubbed via a relative own-named link"
    )
    assert unswept == [rel], "the unsafe path must be reported for an operator"
    assert victim_path.exists()


def test_erasure_still_scrubs_its_own_export(scrubbed):
    owner = 930000000000000003
    path = f"dsar/2026/11/dsar_{owner}.json"
    db = _FakeDB([_row(owner, path, owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [path], "the account's own export must still be scrubbed"
    assert unswept == []
