"""Attachment file-id metadata is derived once per message-list response.

A channel/pins/search page runs ``batch_attachment_file_ids`` to hydrate the
page's attachment file ids and then ``_message_to_response`` to project each
row into the client response. Both stages used to ``json.loads`` the same
stored attachment ``metadata`` string, so a page of N attachments carrying a
``file_id`` paid 2N parses; a bulk-resolved attachment even paid two parses
inside the build stage alone (scan + hydration). The build stage now caches the
single parsed dict back on the attachment and the hydration pass and the
projection reuse it. Response bytes and the zero-query serializer path are
unchanged.
"""

import json

import pytest

from src.api.routes.messages import helpers
from src.api.routes.messages.helpers import (
    _message_to_response,
    batch_attachment_file_ids,
)

pytestmark = [pytest.mark.messaging, pytest.mark.unit]

MSG_ID = 1500
ATT_ID = 2500


class _CountingMedia:
    """Media wiring with controllable bulk and single-file lookups."""

    def __init__(self, bulk_files=None):
        self.bulk_calls = 0
        self.single_calls = 0
        self._bulk_files = bulk_files or {}

    def get_files_by_filenames(self, filenames):
        self.bulk_calls += 1
        return {
            name: type("File", (), {"id": 777})()
            for name in filenames
            if name in self._bulk_files
        }

    def get_file_by_filename(self, filename):
        self.single_calls += 1
        return type("File", (), {"id": 777})()


def _message(raw_metadata):
    return {
        "id": MSG_ID,
        "author_id": 7,
        "content": "see attachment",
        "created_at": 1_700_000_000_000,
        "channel_id": 55,
        "attachments": [
            {
                "id": ATT_ID,
                "filename": "a.png",
                "url": "/api/v1/media/attachments/stored-a.png",
                "content_type": "image/png",
                "size": 1,
                "metadata": raw_metadata,
            }
        ],
    }


def _count_loads(monkeypatch, raw):
    calls = []
    real_loads = helpers.json.loads

    def counting_loads(s, *a, **k):
        if s == raw:
            calls.append(s)
        return real_loads(s, *a, **k)

    monkeypatch.setattr(helpers.json, "loads", counting_loads)
    return calls


def test_stored_file_id_metadata_parsed_once_across_build_and_projection(monkeypatch):
    raw = json.dumps({"file_id": 777, "note": "attached"})
    calls = _count_loads(monkeypatch, raw)
    media = _CountingMedia()
    msg = _message(raw)

    batch_attachment_file_ids([msg], media_mod=media)
    resp = _message_to_response(
        msg, media_mod=media, suppress_embeds=False, viewer_user_id=None
    )

    # Pre-fix this was two derivations: the build scan and the projection.
    assert len(calls) == 1
    assert msg["attachments"][0]["metadata"] == {"file_id": 777, "note": "attached"}
    assert media.single_calls == 0
    assert str(resp.attachments[0].id) == str(ATT_ID)
    assert resp.attachments[0].filename == "a.png"


def test_bulk_hydrated_metadata_parsed_once_across_build_stages(monkeypatch):
    raw = json.dumps({"note": "no stored file id"})
    calls = _count_loads(monkeypatch, raw)
    media = _CountingMedia(bulk_files={"stored-a.png": 1})
    msg = _message(raw)

    batch_attachment_file_ids([msg], media_mod=media)
    resp = _message_to_response(
        msg, media_mod=media, suppress_embeds=False, viewer_user_id=None
    )

    # Pre-fix this was two derivations inside the build stage alone (scan and
    # bulk hydration); the projection then saw the hydrated dict.
    assert len(calls) == 1
    assert media.bulk_calls == 1
    assert media.single_calls == 0
    assert msg["attachments"][0]["metadata"]["file_id"] == 777
    assert resp.attachments[0] is not None
