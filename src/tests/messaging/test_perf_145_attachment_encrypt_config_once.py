"""PERF-145: attachment sends resolve the encrypt config once per batch.

``send_message`` used to call the pure helper ``_get_config`` with the
identical constant key ``encrypt_attachments`` once per attachment. The value
is now computed once into a local before the loop and reused. Assertions are
call counts and values only; no timing measurements.
"""

import pytest

pytestmark = pytest.mark.messaging

ATTACHMENTS = [
    {
        "filename": f"f{i}.txt",
        "content_type": "text/plain",
        "size": 10,
        "url": f"/media/f{i}.txt",
    }
    for i in range(4)
]


def _spy_encrypt_config(messaging_manager, monkeypatch, forced=None):
    """Count reads of the encrypt_attachments key; optionally force its value."""
    svc = messaging_manager._message_svc
    real = svc._get_config
    calls = []

    def spy(key, default=None):
        if key == "encrypt_attachments":
            calls.append(key)
            if forced is not None:
                return forced
        return real(key, default)

    monkeypatch.setattr(svc, "_get_config", spy)
    return calls


def _send_attachments(messaging_manager, two_users):
    sender, _recipient = two_users
    dm = messaging_manager.create_dm(sender.id, _recipient.id)
    msg = messaging_manager.send_message(
        sender.id,
        dm.id,
        "files",
        attachments=[dict(a) for a in ATTACHMENTS],
    )
    return sender, msg


def test_encrypt_config_read_once_for_multi_attachment_send(
    messaging_manager, two_users, monkeypatch
):
    calls = _spy_encrypt_config(messaging_manager, monkeypatch)

    _sender, msg = _send_attachments(messaging_manager, two_users)

    assert msg is not None
    assert calls == ["encrypt_attachments"]


def test_hoisted_encrypt_config_value_still_drives_storage(
    messaging_manager, two_users, monkeypatch
):
    calls = _spy_encrypt_config(messaging_manager, monkeypatch, forced=False)

    sender, msg = _send_attachments(messaging_manager, two_users)

    assert calls == ["encrypt_attachments"]
    stored = messaging_manager.get_attachments(sender.id, msg.id)
    assert len(stored) == len(ATTACHMENTS)
    assert [a.url for a in stored] == [a["url"] for a in ATTACHMENTS]
