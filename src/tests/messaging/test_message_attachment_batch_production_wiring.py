"""Attachment file-id hydration must stay batched under the production wiring.

``api.get_media()`` returns the ``src.core.media`` *module* (which proxies
manager calls), not the manager itself. ``batch_attachment_file_ids`` calls
``get_files_by_filenames`` on whatever it is given; when the module did not
expose that bulk helper the call raised ``AttributeError``, was swallowed by
the helper's fail-open fallback, and serializer time issued one
``get_file_by_filename()`` SQL query per attachment on every message page.
These tests pin the query count so the regression cannot creep back in.
"""

import pytest

import src.api as api
from src.api.routes.messages.helpers import (
    _message_to_response,
    batch_attachment_file_ids,
)
from src.core import media as media_module


def _message(i):
    return {
        "id": 10_000 + i,
        "author_id": 7,
        "content": f"attachment message {i}",
        "created_at": 1_700_000_000_000 + i,
        "channel_id": 55,
        "attachments": [
            {
                "id": 20_000 + i,
                "filename": f"file-{i}.png",
                "url": f"/api/v1/media/attachments/stored-{i}.png",
                "content_type": "image/png",
                "size": 1,
                "metadata": None,
            }
        ],
    }


@pytest.mark.messaging
def test_media_module_exposes_bulk_filename_lookup(monkeypatch):
    """Production wiring (``api.get_media()``) must expose the batched helper."""
    monkeypatch.setattr(api, "_media", None)  # force the module fallback
    assert api.get_media() is media_module
    assert callable(getattr(media_module, "get_files_by_filenames", None))


class _ManagerOnlyBulk:
    def __init__(self):
        self.calls = []

    def get_files_by_filenames(self, filenames):
        self.calls.append(tuple(filenames))
        return {name: type("File", (), {"id": 99})() for name in filenames}


class _ModuleWithoutBulk:
    """A module wiring that only proxies single-file lookups."""

    def __init__(self, manager):
        self.manager = manager

    def _get_manager(self):
        return self.manager


@pytest.mark.messaging
def test_batch_helper_resolves_bulk_lookup_through_manager_proxy():
    manager = _ManagerOnlyBulk()
    media_mod = _ModuleWithoutBulk(manager)
    messages = [_message(i) for i in range(10)]

    batch_attachment_file_ids(messages, media_mod=media_mod)

    assert len(manager.calls) == 1
    assert set(manager.calls[0]) == {
        f"stored-{i}.png" for i in range(len(messages))
    }


@pytest.mark.messaging
def test_attachment_hydration_costs_one_query_regardless_of_page_size(
    test_client, db, monkeypatch
):
    """Bulk hydration is one SQL round trip; serialization adds none.

    Before the fix the batch helper silently no-opped on the module wiring and
    serialization paid one query per attachment (N for an N-message page).
    """
    # The test client wires the media *manager*; production (bootstrap/app.py)
    # wires the module. Pin the production wiring for this regression.
    monkeypatch.setattr(api, "_media", media_module)
    messages = [_message(i) for i in range(25)]
    for i in range(len(messages)):
        db.execute(
            "INSERT INTO media_files "
            "(id, filename, original_filename, content_type, size, media_type, "
            " storage_backend, storage_path, checksum, uploaded_by, uploaded_at, "
            " metadata, scan_status, scan_result, deleted, deleted_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                30_000 + i,
                f"stored-{i}.png",
                f"file-{i}.png",
                "image/png",
                1,
                "image",
                "local",
                f"attachments/stored-{i}.png",
                None,
                7,
                1_700_000_000_000,
                None,
                "clean",
                None,
                0,
                None,
            ),
        )

    queries = []
    original_execute = db.execute

    def counting_execute(sql, *args, **kwargs):
        queries.append(sql)
        return original_execute(sql, *args, **kwargs)

    db.execute = counting_execute
    try:
        batch_attachment_file_ids(messages, media_mod=api.get_media())
        hydrated = len(queries)
        responses = [
            _message_to_response(
                m,
                media_mod=api.get_media(),
                suppress_embeds=False,
                viewer_user_id=None,
            )
            for m in messages
        ]
    finally:
        db.execute = original_execute

    assert hydrated == 1, "attachment metadata must resolve in one batched query"
    assert len(queries) == 1, (
        "serialization must issue zero per-attachment queries; "
        f"got {len(queries) - hydrated}"
    )
    assert all(
        r.attachments[0].url.startswith("/api/v1/media/attachments/stored-")
        for r in responses
    )
