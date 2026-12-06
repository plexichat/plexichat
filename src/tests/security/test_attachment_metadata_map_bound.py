"""SEC-ZB289: the attachment metadata map on the permission-gated message-send route must be bounded at the schema gate.

FastAPI materialises MessageCreateRequest (including every AttachmentRequest)
before the handler's token/channel-authorisation gates run. The map is then
serialised into msg_attachments.metadata and echoed to every client that
renders the message, so admit no more than a fixed number of entries.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.messages import AttachmentRequest

MAX_ENTRIES = 64
BASE = {
    "filename": "x.txt",
    "content_type": "text/plain",
    "size": 1,
    "url": "https://example.test/x",
}


def _metadata(count):
    return {f"k{i}": "v" for i in range(count)}


def test_attachment_metadata_accepts_the_bound():
    payload = {**BASE, "metadata": _metadata(MAX_ENTRIES)}
    assert AttachmentRequest(**payload).metadata == _metadata(MAX_ENTRIES)


def test_attachment_metadata_rejects_oversized_map():
    payload = {**BASE, "metadata": _metadata(MAX_ENTRIES + 1)}
    with pytest.raises(ValidationError):
        AttachmentRequest(**payload)
