"""PERF: a completed bulk attachment lookup must not be retried per item.

``batch_attachment_file_ids`` hydrates ``metadata['file_id']`` for a whole page
in one media query. When the bulk lookup runs but finds nothing (the media row
was deleted, or the stored URL is dangling), the serializer used to fall back
to ``get_file_by_filename`` for every attachment anyway -- one SQL query per
row, even though the bulk pass had just queried the same store with the same
filters. The helper now reports that the page was covered and the serializer
skips the redundant retry. These tests pin the call counts and the byte-equal
response, and keep the legacy fallback for a missing/failed bulk API.
"""

from types import SimpleNamespace

import pytest

from src.api.routes.messages.helpers import (
    _message_to_response,
    batch_attachment_file_ids,
)

MEDIA_PREFIX = "/api/v1/media/attachments/"


class _Media:
    """Minimal media module: bulk + single filename lookups, counted."""

    def __init__(self, files=None, fail_bulk=False):
        self.files = files or {}
        self.fail_bulk = fail_bulk
        self.bulk_calls = []
        self.single_calls = []

    def get_files_by_filenames(self, filenames):
        self.bulk_calls.append(list(filenames))
        if self.fail_bulk:
            raise RuntimeError("media store unavailable")
        return {name: self.files[name] for name in filenames if name in self.files}

    def get_file_by_filename(self, filename):
        self.single_calls.append(filename)
        return self.files.get(filename)

    def sign_url(self, file_id, user_id=None, url=None):
        return SimpleNamespace(url=f"{url}?signed={file_id}")


def _message(index, *, filename=None, metadata=None):
    filename = filename or f"file-{index}.bin"
    attachment = SimpleNamespace(
        id=100 + index,
        filename=filename,
        url=f"{MEDIA_PREFIX}{filename}",
        content_type="application/octet-stream",
        size=10,
        checksum=None,
        metadata=metadata,
    )
    return SimpleNamespace(
        id=1000 + index,
        author_id=7,
        conversation_id=55,
        content=f"message {index}",
        created_at=1_700_000_000_000 + index,
        attachments=[attachment],
        embeds=[],
        metadata=None,
    )


def _serialize(message, media, bulk_checked):
    return _message_to_response(
        message,
        media_mod=media,
        viewer_user_id=1,
        attachment_filenames_bulk_checked=bulk_checked,
    )


@pytest.mark.api
def test_bulk_miss_reports_covered_and_serializer_skips_per_item_lookup():
    media = _Media(files={})
    messages = [_message(i) for i in range(10)]

    assert batch_attachment_file_ids(messages, media_mod=media) is True
    assert len(media.bulk_calls) == 1

    responses = [_serialize(message, media, bulk_checked=True) for message in messages]

    assert media.single_calls == []
    assert [len(response.attachments) for response in responses] == [1] * 10
    for response, filename in zip(responses, [f"file-{i}.bin" for i in range(10)]):
        assert response.attachments[0].url == f"{MEDIA_PREFIX}{filename}"


@pytest.mark.api
def test_bulk_miss_response_matches_legacy_per_item_fallback():
    """The skipped retry returned nothing, so the response is unchanged."""
    media = _Media(files={})
    messages = [_message(i) for i in range(5)]
    assert batch_attachment_file_ids(messages, media_mod=media) is True

    for message in messages:
        batched = _serialize(message, media, bulk_checked=True)
        legacy = _serialize(message, media, bulk_checked=False)
        assert batched.model_dump() == legacy.model_dump()

    # The legacy arm proves the fallback really did run and miss.
    assert sorted(media.single_calls) == sorted(f"file-{i}.bin" for i in range(5))


@pytest.mark.api
def test_failed_bulk_lookup_keeps_legacy_per_item_fallback():
    media = _Media(files={}, fail_bulk=True)
    messages = [_message(i) for i in range(3)]

    assert batch_attachment_file_ids(messages, media_mod=media) is False

    for message in messages:
        _serialize(message, media, bulk_checked=False)

    assert sorted(media.single_calls) == ["file-0.bin", "file-1.bin", "file-2.bin"]


@pytest.mark.api
def test_missing_bulk_api_keeps_legacy_per_item_fallback():
    media = _Media(files={})
    media.get_files_by_filenames = None
    messages = [_message(0)]

    assert batch_attachment_file_ids(messages, media_mod=media) is False

    _serialize(messages[0], media, bulk_checked=False)
    assert media.single_calls == ["file-0.bin"]


@pytest.mark.api
def test_hydrated_file_ids_stay_zero_query_and_page_is_covered():
    files = {f"file-{i}.bin": SimpleNamespace(id=500 + i) for i in range(4)}
    media = _Media(files=files)
    messages = [_message(i) for i in range(4)]

    assert batch_attachment_file_ids(messages, media_mod=media) is True

    for message, index in zip(messages, range(4)):
        assert message.attachments[0].metadata["file_id"] == 500 + index
        _serialize(message, media, bulk_checked=True)

    assert media.single_calls == []
