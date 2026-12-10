"""PERF: one edit reuses the CAS write result instead of reloading it.

``edit_message`` wrote the edit and then called ``get_message`` again, which
re-read the same ``msg_messages`` row and re-ran the participation and live
channel-read gates the call had already enforced. The repository CAS now
returns the post-update row (``RETURNING *``), so the edited message is
hydrated from the authoritative write result: no second row SELECT, no
second conversation-id probe after the UPDATE, and no duplicate gate walk.
Pin/attachment hydration and the cached payload are unchanged.

Call-count assertions only (no timing).
"""

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.messaging]


def test_edit_does_not_reload_the_row_it_just_updated(dm_with_message, monkeypatch):
    """The post-update message comes from RETURNING, not a get_message reload."""
    user1, _user2, _dm, msg, _polls, messaging = dm_with_message
    svc = messaging._message_svc
    reloads = []
    real_get_message = svc.get_message

    def spy_get_message(user_id, message_id):
        reloads.append(int(message_id))
        return real_get_message(user_id, message_id)

    monkeypatch.setattr(svc, "get_message", spy_get_message)

    edited = svc.edit_message(user1.id, msg.id, "edited for perf")

    assert edited.id == msg.id
    assert edited.content == "edited for perf"
    assert reloads == []


def test_cas_update_returns_the_row_without_a_followup_select(
    dm_with_message, monkeypatch
):
    """The CAS UPDATE itself yields the row; no extra conversation-id SELECT."""
    _user1, _user2, _dm, msg, _polls, messaging = dm_with_message
    repo = messaging._message_svc._repo
    probes = []
    real_probe = repo._get_conv_id

    def spy_probe(message_id):
        probes.append(int(message_id))
        return real_probe(message_id)

    monkeypatch.setattr(repo, "_get_conv_id", spy_probe)
    revision = int(msg.edited_at or msg.updated_at or 0)

    updated = repo.update_content_if_revision(
        msg.id, revision, "cas content", 1800000000000
    )

    assert probes == []
    assert updated is not None
    assert updated["id"] == msg.id
    assert updated["content"] == "cas content"
