"""Push payload shape: documented fields only, and content stays in ``body``.

``data`` is forwarded to FCM/APNs/Web Push and is routinely stored or logged by
the push service and the client, so it must carry routing metadata only. The
private message preview is delivered through the documented ``body`` field
(``PushPayload.body``); it must never leak into ``data`` or be echoed into the
title. This pins the exact key set so an extra field cannot be added silently.
"""

import json

import pytest

from src.core.notifications.models import MentionType, Notification

pytestmark = [pytest.mark.notifications, pytest.mark.unit]

# The routing fields consumed by the client when a notification is tapped.
DOCUMENTED_DATA_FIELDS = {
    "notification_id",
    "message_id",
    "conversation_id",
    "server_id",
    "channel_id",
    "thread_id",
    "mention_type",
}

SECRET_BODY = "my password is hunter2 - private message"


def _notification(**overrides) -> Notification:
    base = dict(
        id=101,
        user_id=202,
        author_id=303,
        message_id=404,
        conversation_id=505,
        server_id=606,
        channel_id=707,
        thread_id=None,
        mention_type=MentionType.USER,
        content_preview=SECRET_BODY,
    )
    base.update(overrides)
    return Notification(**base)


def test_push_data_has_exactly_the_documented_fields(notification_manager):
    payload = notification_manager.prepare_push_payload(_notification())

    assert set(payload.data) == DOCUMENTED_DATA_FIELDS


def test_push_content_is_only_in_the_documented_body(notification_manager):
    payload = notification_manager.prepare_push_payload(_notification())

    # The preview is the documented body of the push ...
    assert payload.body == SECRET_BODY
    # ... and nowhere else: not in the title, not in any data value.
    assert SECRET_BODY not in payload.title
    for field, value in payload.data.items():
        assert SECRET_BODY not in str(value), (
            f"private message content leaked into push data field {field!r}"
        )
    for forbidden in ("content", "content_preview", "body", "title"):
        assert forbidden not in payload.data


def test_push_data_values_are_json_safe_scalars(notification_manager):
    payload = notification_manager.prepare_push_payload(_notification())

    # Every value crosses the Web Push json.dumps hop verbatim; only strings
    # (already stringified ids / mention type) and None are allowed.
    for field, value in payload.data.items():
        assert value is None or isinstance(value, str), (
            f"push data field {field!r} is not a JSON-safe scalar: {value!r}"
        )
    json.dumps(payload.data)  # must not raise
