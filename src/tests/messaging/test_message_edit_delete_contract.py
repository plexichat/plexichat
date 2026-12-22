"""Contract pins for message edit/delete.

Covers the parts of the edit/delete contract that no existing test pinned
end-to-end:

* edit is author-only, but the configured edit window has a permission
  override for conversation OWNER/ADMIN (delete separately allows the
  override: an OWNER may delete a member's message they can never edit);
* a plain non-author participant is denied both mutations;
* an edit after deletion is a not-found, never a resurrection;
* a repeated soft delete is idempotent and leaves exactly one blank
  tombstone row (with the ``deleted_by_user`` marker) that refetches render;
* a deleted message drops out of the pinned list, out of search and out of
  transcript exports, and its reactions are no longer readable;
* delete unlinks thread references;
* an edit reaches gateway subscribers as exactly one MESSAGE_UPDATE with
  the new content, fanned out to the conversation participants.

Run with: pytest src/tests/messaging/test_message_edit_delete_contract.py -q -n 0
"""

import asyncio
import json
import uuid

import pytest

import src.api.websocket as ws_module
from src.api.routes.messages.messages_crud.broadcast import BroadcastMixin
from src.api.routes.messages.helpers import _message_to_response
from src.core.auth.models import AccountType, TokenInfo
from src.core.events.types import EventType
from src.core.messaging.exceptions import (
    MessageAccessDeniedError,
    MessageEditWindowExpiredError,
    MessageNotFoundError,
)

pytestmark = [pytest.mark.messaging]


# --- helpers ---------------------------------------------------------------


class _DmServers:
    """Live servers store that positively reports "not a channel" for DMs."""

    _setup_complete = True

    def get_channel(self, channel_id, user_id):
        return None

    def channel_exists(self, channel_id):
        return False

    def get_channel_by_conversation(self, conversation_id):
        return None

    def get_channel_conversation_id(self, channel_id):
        return None


class RecordingDispatcher:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, [str(u) for u in user_ids]))


def _token_info(user_id, username):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=username,
        account_type=AccountType.USER,
    )


async def _drain_broadcast_tasks():
    """The broadcast is a fire-and-forget create_task(); let it run."""
    for _ in range(5):
        await asyncio.sleep(0)
    pending = [
        t
        for t in asyncio.all_tasks()
        if t is not asyncio.current_task() and not t.done()
    ]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)


def _age_message(db, msg, age_ms=61_000):
    db.execute(
        "UPDATE msg_messages SET created_at = ? WHERE id = ?",
        (int(msg.created_at) - age_ms, msg.id),
    )


@pytest.fixture
def edit_window(messaging_manager):
    """Tight edit window (60s) restored afterwards."""
    cfg = messaging_manager._message_svc._config
    cfg["edit_window_seconds"] = 60
    yield 60
    cfg.pop("edit_window_seconds", None)


# --- edits -----------------------------------------------------------------


def test_edit_window_expired_denies_plain_author(
    db, messaging_manager, two_users, edit_window
):
    """A plain DM author has no override: an aged message is locked."""
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "old")
    _age_message(db, msg)

    with pytest.raises(MessageEditWindowExpiredError):
        messaging_manager.edit_message(user1.id, msg.id, "late")


def test_edit_window_owner_override(
    db, messaging_manager, group_conversation, edit_window
):
    """Conversation OWNER keeps editing past the window (permission override)."""
    group, owner, _member, _member2, _messaging = group_conversation
    msg = messaging_manager.send_message(owner.id, group.id, "old owner message")
    _age_message(db, msg)

    edited = messaging_manager.edit_message(owner.id, msg.id, "late owner edit")

    assert edited.content == "late owner edit"
    assert edited.edited_at is not None


def test_owner_can_delete_but_never_edit_member_message(
    messaging_manager, group_conversation
):
    """Edit is author-only; delete has the OWNER permission override.

    Pins the asymmetry: an OWNER is granted the delete override but is
    still refused the edit (the authorship check has no override).
    """
    group, owner, member, _member2, _messaging = group_conversation
    msg = messaging_manager.send_message(member.id, group.id, "member message")

    with pytest.raises(MessageAccessDeniedError):
        messaging_manager.edit_message(owner.id, msg.id, "owner rewrite")

    assert messaging_manager.delete_message(owner.id, msg.id) is True


def test_non_author_participant_denied_without_permission(
    messaging_manager, group_conversation
):
    """A plain participant can neither edit nor delete a peer's message."""
    group, _owner, member, member2, _messaging = group_conversation
    msg = messaging_manager.send_message(member.id, group.id, "peer message")

    with pytest.raises(MessageAccessDeniedError):
        messaging_manager.edit_message(member2.id, msg.id, "hijack")

    with pytest.raises(MessageAccessDeniedError):
        messaging_manager.delete_message(member2.id, msg.id)


def test_edit_after_delete_is_not_found(messaging_manager, two_users):
    """A tombstone is not editable: no resurrection through the edit path."""
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "to delete")
    assert messaging_manager.delete_message(user1.id, msg.id) is True

    with pytest.raises(MessageNotFoundError):
        messaging_manager.edit_message(user1.id, msg.id, "back from the dead")


# --- deletes ---------------------------------------------------------------


def test_double_soft_delete_is_idempotent(messaging_manager, two_users, db):
    """Deleting an already-deleted message succeeds without duplicating rows."""
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "delete me twice")

    assert messaging_manager.delete_message(user1.id, msg.id) is True
    # Second delete hits the tombstone; it is a no-op success, not an error.
    assert messaging_manager.delete_message(user1.id, msg.id) is True

    rows = db.fetch_all("SELECT * FROM msg_messages WHERE id = ?", (msg.id,))
    assert len(rows) == 1
    row = rows[0]
    assert int(row["deleted"]) == 1
    assert row["content"] == ""
    assert json.loads(row["metadata"]).get("deleted_by_user") is True

    # Refetches render the tombstone (flag-driven, content is gone).
    tombstone = messaging_manager.get_message(user1.id, msg.id)
    assert tombstone is not None
    assert tombstone.deleted is True
    assert tombstone.content == ""


def test_pinned_list_excludes_deleted_message(
    messaging_manager, two_users, monkeypatch
):
    """A pin on a deleted message is not listed (pin rows are not recycled)."""
    from src.core.messaging.services import pin as pin_module

    # The channel-view gate has its own dedicated tests; here the DM grant is
    # genuine, so stub it and focus on the deleted-message listing filter.
    monkeypatch.setattr(
        pin_module, "_can_view_conversation_messages", lambda user_id, cid: True
    )

    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "pin me")
    assert messaging_manager.pin_message(user1.id, msg.id) is True
    assert [m.id for m in messaging_manager.get_pinned_messages(user1.id, dm.id)] == [
        msg.id
    ]

    assert messaging_manager.delete_message(user1.id, msg.id) is True

    assert messaging_manager.get_pinned_messages(user1.id, dm.id) == []


def test_reaction_reads_denied_after_delete(
    messaging_manager, reaction_manager, two_users
):
    """Reactions on a deleted message are not readable."""
    from src.core.reactions.exceptions import MessageNotFoundError as ReactionNotFound

    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "react then delete")
    reaction_manager.add_reaction(user2.id, msg.id, "👍")

    assert messaging_manager.delete_message(user1.id, msg.id) is True

    with pytest.raises(ReactionNotFound):
        reaction_manager.get_reactions(user2.id, msg.id)


def test_hard_delete_cascades_notification_rows(messaging_manager, two_users, db):
    """A hard delete leaves no notification row carrying the message preview."""
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "notify me")
    db.execute(
        "INSERT INTO notif_notifications "
        "(id, user_id, sender_id, message_id, conversation_id, mention_type, "
        "content_preview, read, created_at) "
        "VALUES (?, ?, ?, ?, ?, 'user', ?, 0, ?)",
        (msg.id, user2.id, user1.id, msg.id, dm.id, "notify me preview", 1),
    )

    assert messaging_manager.delete_message(user1.id, msg.id, hard_delete=True) is True

    assert (
        db.fetch_one(
            "SELECT id FROM notif_notifications WHERE message_id = ?", (msg.id,)
        )
        is None
    )


def test_delete_unlinks_thread_links(messaging_manager, two_users, monkeypatch):
    """Deleting a message drops its thread references (best-effort wiring)."""
    import src.core.threads as threads_mod

    unlinked = []
    monkeypatch.setattr(
        threads_mod,
        "unlink_deleted_message",
        lambda mid: unlinked.append(int(mid)) or 0,
    )

    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "threaded")

    assert messaging_manager.delete_message(user1.id, msg.id) is True
    assert unlinked == [int(msg.id)]


# --- fan-out and downstream reads ------------------------------------------


@pytest.mark.asyncio
async def test_edit_broadcasts_one_update_to_participants(
    messaging_manager, two_users, monkeypatch
):
    """An edit reaches subscribers as exactly one MESSAGE_UPDATE."""
    dispatcher = RecordingDispatcher()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)

    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "before")
    edited = messaging_manager.edit_message(user1.id, msg.id, "after")

    response = _message_to_response(
        edited,
        "u1",
        None,
        author_badges=[],
        channel_id=dm.id,
        viewer_user_id=user1.id,
    )
    mixin = BroadcastMixin()
    await mixin._broadcast_message_update(
        response,
        dm.id,
        _DmServers(),
        messaging_manager,
        _token_info(user1.id, "u1"),
        conversation_id=dm.id,
        preresolved_non_server=True,
    )
    await _drain_broadcast_tasks()

    assert len(dispatcher.dispatched) == 1
    event, recipients = dispatcher.dispatched[0]
    assert event.event_type is EventType.MESSAGE_UPDATE
    assert event.data["content"] == "after"
    assert set(recipients) == {str(user1.id), str(user2.id)}


def test_search_excludes_deleted_message(messaging_manager, two_users):
    """Delete removes the message from search results end-to-end."""
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    needle = f"deleteme{uuid.uuid4().hex[:8]}"
    msg = messaging_manager.send_message(user1.id, dm.id, needle)

    before = messaging_manager.search_messages(user1.id, dm.id, needle)
    assert any(int(m.id) == int(msg.id) for m in before)

    assert messaging_manager.delete_message(user1.id, msg.id) is True

    after = messaging_manager.search_messages(user1.id, dm.id, needle)
    assert all(int(m.id) != int(msg.id) for m in after)


def test_export_does_not_leak_deleted_message_content(messaging_manager, two_users, db):
    """Transcript exports carry no content from a deleted message."""
    from src.core.messaging.repositories.message import MessageRepository
    from src.core.messaging.repositories.participant import ParticipantRepository
    from src.core.messaging.services.export import TranscriptExportService

    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    secret = f"exportsecret{uuid.uuid4().hex[:8]}"
    msg = messaging_manager.send_message(user1.id, dm.id, secret)

    assert messaging_manager.delete_message(user1.id, msg.id) is True

    svc = TranscriptExportService(db, MessageRepository(db), ParticipantRepository(db))
    rows = svc._get_messages_for_export(user1.id, dm.id)
    content, _mime = svc._generate_json(rows, user1.id)

    assert secret not in content
