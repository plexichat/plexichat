"""Three-user HTTP contract for DM and group conversations.

What has an HTTP surface (and is pinned end-to-end through the real FastAPI
app):

* ``POST/GET /api/v1/users/@me/channels`` -- opening a 1:1 DM is idempotent
  in both directions (one conversation, no duplicate), the list carries the
  counterpart and the last message, and it never mixes group conversations
  into the DM list;
* ``/api/v1/channels/{id}/messages`` -- sending and paging in a DM and in a
  group, with the exact ``MESSAGE_CREATE`` gateway frame and its audience;
* the per-conversation read state -- unread count, aggregate
  ``/users/@me/unread``, ack (with its ``MESSAGE_ACK`` frame), last-read and
  mark-unread;
* a non-member is refused existence-blind: for every stored-state read or
  mutation the response for a real conversation is byte-identical to the
  response for an id that never existed.

Group creation and participant management have **no HTTP endpoints** in this
API (only ``POST /users/@me/channels`` creates a conversation, and it always
creates a 1:1 DM). Their contract is the messaging manager's, exercised here
with the real wired manager: creation with an initial member set, the
owner/admin/member permission split on add/remove, self-leave with ownership
transfer, the owner self-removal guard, and the system messages the API then
serves over HTTP (``group_created`` / ``user_added`` / ``user_removed`` /
``user_left``). Membership changes have no dedicated gateway event type -- the
client renders those system messages -- while gateway frames are pinned for
the event families that do exist (message create and message ack).

Run with: pytest src/tests/api/test_dm_group_http_contract.py -q -n 0
"""

import asyncio
import uuid
from unittest.mock import patch

import pytest

import src.api.websocket as ws_module
from src.api.routes.messages import read_receipts as read_receipts_module
from src.api.routes.messages.messages_crud import broadcast as broadcast_module
from src.core.database import invalidate_pattern
from src.core.events.types import EventType
from src.core.messaging.models import ParticipantRole
from src.utils import encryption

pytestmark = [pytest.mark.api, pytest.mark.messaging]

API = "/api/v1"
MISSING_ID = "999999999999999999"
DM_LIST_PREFIX = "user_dm_channels_api"


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


def _register(modules, name):
    unique = uuid.uuid4().hex[:8]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return modules.auth.register(
            username=f"{name}_{unique}",
            email=f"{name}_{unique}@example.com",
            password="TestPass123!",
        )


def _login_token(modules, user):
    with patch.object(encryption, "verify_password", return_value=True):
        return modules.auth.login(user.username, "TestPass123!").token


class _Crew:
    """Three real users with bearer tokens."""

    def __init__(
        self, owner, owner_token, member, member_token, outsider, outsider_token
    ):
        self.owner = owner
        self.owner_token = owner_token
        self.member = member
        self.member_token = member_token
        self.outsider = outsider
        self.outsider_token = outsider_token

    def token(self, user):
        return {
            self.owner.id: self.owner_token,
            self.member.id: self.member_token,
            self.outsider.id: self.outsider_token,
        }[user.id]


@pytest.fixture
def crew(modules, test_user_with_token, second_test_user):
    outsider = _register(modules, "contract_out")
    return _Crew(
        owner=test_user_with_token["user"],
        owner_token=test_user_with_token["token"],
        member=second_test_user["user"],
        member_token=second_test_user["token"],
        outsider=outsider,
        outsider_token=_login_token(modules, outsider),
    )


@pytest.fixture(autouse=True)
def wired_messaging(modules, monkeypatch):
    """Make the module-level messaging API reachable from the HTTP handlers.

    ``test_client`` wires the manager into ``src.api``, but a few read-state
    handlers (ack / last-read / mark-unread / the ACK fan-out) resolve
    ``src.core.messaging`` directly, exactly as production does. Production
    also passes the module facade to the API, which exposes ``get_manager``;
    the test wiring passes the manager itself, so provide that one facade
    method here. Both changes are restored after the test.
    """
    from src.core import messaging as messaging_module

    saved_manager = getattr(messaging_module, "_manager", None)
    saved_complete = getattr(messaging_module, "_setup_complete", False)
    messaging_module._manager = modules.messaging
    messaging_module._setup_complete = True
    if not hasattr(modules.messaging, "get_manager"):
        monkeypatch.setattr(
            modules.messaging, "get_manager", lambda: modules.messaging, raising=False
        )
    yield modules.messaging
    messaging_module._manager = saved_manager
    messaging_module._setup_complete = saved_complete


class _CaptureDispatcher:
    """Dispatcher stand-in recording exactly what the gateway would send."""

    def __init__(self):
        self.events = []

    async def dispatch_event(self, event, user_ids):
        self.events.append((event.event_type, event.data, list(user_ids)))

    def on_event(self, event, user_ids):
        """Sync dispatcher entry used by non-message fan-out (notifications).

        Membership/read contract tests do not assert notification frames, so
        this is a deliberate no-op: it keeps the stand-in dispatcher shaped
        like the real one without widening what the gateway assertions cover.
        """

    def frames(self, event_type):
        return [
            (data, user_ids)
            for captured_type, data, user_ids in self.events
            if captured_type == event_type
        ]


class _CoroutineCollector:
    """Registry stand-in that keeps detached fan-out coroutines for the test.

    The HTTP response must never wait on fan-out, so the routes schedule it as
    a detached task. A TestClient request runs in its own short-lived portal,
    which would cancel the task at response time; collecting the coroutine and
    awaiting it after the response makes the assertion deterministic without
    changing the production path.
    """

    def __init__(self):
        self.coros = []
        self.dropped = 0

    @property
    def pending(self):
        return 0

    def pending_tasks(self):
        return ()

    def spawn(self, coro):
        self.coros.append(coro)
        return True


@pytest.fixture
def gateway(monkeypatch):
    capture = _CaptureDispatcher()
    broadcasts = _CoroutineCollector()
    receipts = _CoroutineCollector()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: capture)
    monkeypatch.setattr(broadcast_module, "_broadcast_tasks", broadcasts)
    monkeypatch.setattr(read_receipts_module, "_read_receipt_tasks", receipts)
    return capture, broadcasts, receipts


def _run_detached(*collectors):
    for collector in collectors:
        while collector.coros:
            asyncio.run(collector.coros.pop(0))


def _dm_list(client, token):
    # The list is cached for 5s; a write in this test must be visible without
    # sleeping, so drop the entry exactly as expiry/another worker would.
    invalidate_pattern(f"{DM_LIST_PREFIX}:*")
    response = client.get(f"{API}/users/@me/channels", headers=_headers(token))
    assert response.status_code == 200, response.text
    return response.json()


def _create_dm(client, token, recipient_id):
    return client.post(
        f"{API}/users/@me/channels",
        headers=_headers(token),
        json={"recipient_id": str(recipient_id)},
    )


def _send(client, token, conversation_id, content):
    return client.post(
        f"{API}/channels/{conversation_id}/messages",
        headers=_headers(token),
        json={"content": content},
    )


def _messages(client, token, conversation_id, **params):
    return client.get(
        f"{API}/channels/{conversation_id}/messages",
        headers=_headers(token),
        params=params,
    )


def _unread(client, token, conversation_id):
    return client.get(
        f"{API}/channels/{conversation_id}/messages/unread", headers=_headers(token)
    )


def _aggregate_unread(client, token):
    response = client.get(f"{API}/users/@me/unread", headers=_headers(token))
    assert response.status_code == 200, response.text
    return response.json()["unread_counts"]


def _last_read(client, token, conversation_id):
    return client.get(
        f"{API}/channels/{conversation_id}/messages/last-read", headers=_headers(token)
    )


def _ack(client, token, conversation_id, message_id=None):
    params = {"message_id": str(message_id)} if message_id is not None else None
    return client.post(
        f"{API}/channels/{conversation_id}/messages/ack",
        headers=_headers(token),
        params=params,
    )


def _mark_unread(client, token, conversation_id, message_id=None):
    params = {"message_id": str(message_id)} if message_id is not None else None
    return client.post(
        f"{API}/channels/{conversation_id}/messages/mark-unread",
        headers=_headers(token),
        params=params,
    )


def _system_messages(client, token, conversation_id):
    response = _messages(client, token, conversation_id, limit=100)
    assert response.status_code == 200, response.text
    return [
        message
        for message in response.json()
        if (message.get("metadata") or {}).get("system")
    ]


def _participant_ids(modules, conversation_id):
    return {int(pid) for pid in modules.messaging.get_participant_ids(conversation_id)}


def _conversation_type(conversation):
    value = conversation.conversation_type
    return value.value if hasattr(value, "value") else str(value)


# ---------------------------------------------------------------------------
# Opening a DM: idempotent in both directions, one conversation, no duplicate
# ---------------------------------------------------------------------------


def test_open_dm_is_idempotent_in_both_directions(crew, test_client, modules, gateway):
    capture, _broadcasts, _receipts = gateway
    first = _create_dm(test_client, crew.owner_token, crew.member.id)
    assert first.status_code == 200, first.text
    body = first.json()
    dm_id = body["id"]
    assert body["channel_type"] == "dm"
    assert body["recipient_id"] == str(crew.member.id)
    assert body["recipient"] == {
        "id": str(crew.member.id),
        "username": crew.member.username,
    }
    assert body["last_message_id"] is None

    # The reverse direction returns the SAME conversation, with the roles of
    # counterpart flipped -- not a second DM.
    reverse = _create_dm(test_client, crew.member_token, crew.owner.id)
    assert reverse.status_code == 200, reverse.text
    assert reverse.json()["id"] == dm_id
    assert reverse.json()["recipient_id"] == str(crew.owner.id)

    # Repeating the original direction is idempotent too.
    again = _create_dm(test_client, crew.owner_token, crew.member.id)
    assert again.status_code == 200, again.text
    assert again.json()["id"] == dm_id

    # Both sides list exactly one row for the pair: no duplicate.
    for token, counterpart in (
        (crew.owner_token, crew.member),
        (crew.member_token, crew.owner),
    ):
        entries = [row for row in _dm_list(test_client, token) if row["id"] == dm_id]
        assert len(entries) == 1, entries
        assert entries[0]["recipient_id"] == str(counterpart.id)

    # The service agrees it is the pair's single conversation.
    assert modules.messaging.create_dm(crew.owner.id, crew.member.id).id == int(dm_id)

    # Creating/opening a DM emits no gateway frame: the conversation is
    # returned in the HTTP body and discovered by the other side on its next
    # list/read (pinned so a new event type is a deliberate contract change).
    assert capture.events == []


def test_open_dm_rejects_self_malformed_and_unknown_recipients(
    crew, test_client, modules
):
    self_dm = _create_dm(test_client, crew.owner_token, crew.owner.id)
    assert self_dm.status_code == 400
    assert self_dm.json() == {
        "error": {"code": 400, "message": "Cannot create a DM with yourself"}
    }

    malformed = test_client.post(
        f"{API}/users/@me/channels",
        headers=_headers(crew.owner_token),
        json={"recipient_id": "not-a-snowflake"},
    )
    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == 400
    assert malformed.json()["error"]["message"] == "Request validation failed"

    unknown = _create_dm(test_client, crew.owner_token, MISSING_ID)
    assert unknown.status_code == 404
    assert unknown.json() == {"error": {"code": 404, "message": "User not found"}}


# ---------------------------------------------------------------------------
# Listing: counterpart, last message, unread counts; groups stay out
# ---------------------------------------------------------------------------


def test_dm_list_reports_counterpart_and_last_message(crew, test_client, modules):
    dm = _create_dm(test_client, crew.owner_token, crew.member.id).json()
    sent = _send(test_client, crew.owner_token, dm["id"], "last message marker")
    assert sent.status_code == 200, sent.text
    message_id = sent.json()["id"]

    for token, counterpart in (
        (crew.owner_token, crew.member),
        (crew.member_token, crew.owner),
    ):
        rows = _dm_list(test_client, token)
        row = next(entry for entry in rows if entry["id"] == dm["id"])
        assert row["recipient_id"] == str(counterpart.id)
        assert row["recipient"]["username"] == counterpart.username
        assert row["last_message_id"] == message_id

    # A group conversation is not a DM and must not leak into this list.
    group = modules.messaging.create_group(crew.owner.id, "not a dm", [crew.member.id])
    listed_ids = {row["id"] for row in _dm_list(test_client, crew.owner_token)}
    assert str(group.id) not in listed_ids

    # Aggregate unread counts: the recipient has the DM message pending, the
    # author has none of their own message.
    assert _aggregate_unread(test_client, crew.member_token)[dm["id"]] == 1
    assert dm["id"] not in _aggregate_unread(test_client, crew.owner_token)


# ---------------------------------------------------------------------------
# Group creation and the DM/group distinction (manager contract, no HTTP route)
# ---------------------------------------------------------------------------


def test_group_creation_with_initial_members_and_dm_differences(
    crew, test_client, modules
):
    group = modules.messaging.create_group(
        crew.owner.id, "Contract group", [crew.member.id, crew.outsider.id]
    )
    assert group.id != 0
    assert _conversation_type(group) == "group"
    assert group.name == "Contract group"
    assert group.owner_id == crew.owner.id
    assert _participant_ids(modules, group.id) == {
        crew.owner.id,
        crew.member.id,
        crew.outsider.id,
    }
    roles = {
        p.user_id: p.role
        for p in modules.messaging.get_participants(crew.owner.id, group.id)
    }
    assert roles[crew.owner.id] == ParticipantRole.OWNER
    assert roles[crew.member.id] == ParticipantRole.MEMBER
    assert roles[crew.outsider.id] == ParticipantRole.MEMBER

    # The creation event is a system message served over HTTP, not a gateway
    # frame (there is no group/conversation gateway event type).
    created = [
        m
        for m in _system_messages(test_client, crew.owner_token, group.id)
        if m["metadata"].get("event_type") == "group_created"
    ]
    assert len(created) == 1
    assert created[0]["content"] == 'Group "Contract group" created'
    assert created[0]["author_id"] == "0"
    assert created[0]["metadata"] == {
        "event_type": "group_created",
        "system": True,
        "creator_id": crew.owner.id,
    }

    # A 1:1 DM is strictly two-party and structurally immutable...
    dm = _create_dm(test_client, crew.owner_token, crew.member.id).json()
    assert _participant_ids(modules, dm["id"]) == {crew.owner.id, crew.member.id}
    with pytest.raises(modules.messaging.ConversationTypeError):
        modules.messaging.add_participant(crew.owner.id, dm["id"], crew.outsider.id)
    with pytest.raises(modules.messaging.ConversationTypeError):
        modules.messaging.update_conversation(
            crew.owner.id, dm["id"], name="renamed dm"
        )

    # ...while a group is multi-party and owner-managed.
    modules.messaging.add_participant(
        crew.owner.id, group.id, _register(modules, "extra").id
    )
    renamed = modules.messaging.update_conversation(
        crew.owner.id, group.id, name="Renamed group"
    )
    assert renamed.name == "Renamed group"
    with pytest.raises(modules.messaging.ConversationAccessDeniedError):
        modules.messaging.update_conversation(
            crew.member.id, group.id, name="member rename"
        )


# ---------------------------------------------------------------------------
# Adding/removing members: permissions, self-leave, owner guard
# ---------------------------------------------------------------------------


def test_group_member_add_remove_permissions_and_owner_guards(
    crew, test_client, modules, gateway
):
    capture, _broadcasts, _receipts = gateway
    group = modules.messaging.create_group(
        crew.owner.id, "Membership group", [crew.member.id]
    )
    newcomer = _register(modules, "newcomer")

    # A plain member cannot add anyone.
    with pytest.raises(modules.messaging.ConversationAccessDeniedError):
        modules.messaging.add_participant(crew.member.id, group.id, newcomer.id)

    # The owner can, and the add is a system message.
    modules.messaging.add_participant(crew.owner.id, group.id, newcomer.id)
    added = [
        m
        for m in _system_messages(test_client, crew.owner_token, group.id)
        if m["metadata"].get("event_type") == "user_added"
    ]
    assert len(added) == 1
    assert added[0]["content"] == "A user was added to the conversation"
    assert added[0]["metadata"] == {
        "event_type": "user_added",
        "system": True,
        "user_id": newcomer.id,
        "added_by": crew.owner.id,
    }
    assert _participant_ids(modules, group.id) == {
        crew.owner.id,
        crew.member.id,
        newcomer.id,
    }

    # A plain member cannot remove another participant...
    with pytest.raises(modules.messaging.ConversationAccessDeniedError):
        modules.messaging.remove_participant(crew.member.id, group.id, newcomer.id)

    # ...and the owner cannot remove themselves through the kick path.
    with pytest.raises(modules.messaging.ConversationAccessDeniedError) as owner_self:
        modules.messaging.remove_participant(crew.owner.id, group.id, crew.owner.id)
    assert "use leave instead" in str(owner_self.value)

    # The owner can remove someone else, with an exact removal event.
    assert (
        modules.messaging.remove_participant(crew.owner.id, group.id, newcomer.id)
        is True
    )
    removed = [
        m
        for m in _system_messages(test_client, crew.owner_token, group.id)
        if m["metadata"].get("event_type") == "user_removed"
    ]
    assert len(removed) == 1
    assert removed[0]["metadata"] == {
        "event_type": "user_removed",
        "system": True,
        "user_id": newcomer.id,
        "removed_by": crew.owner.id,
    }

    # Self-leave (not kick) is the member's own exit.
    assert modules.messaging.leave_conversation(crew.member.id, group.id) is True
    assert _participant_ids(modules, group.id) == {crew.owner.id}
    left = [
        m
        for m in _system_messages(test_client, crew.owner_token, group.id)
        if m["metadata"].get("event_type") == "user_left"
    ]
    assert len(left) == 1
    assert left[0]["metadata"]["user_id"] == crew.member.id

    # Owner leave with a successor transfers ownership instead of orphaning.
    group2 = modules.messaging.create_group(
        crew.owner.id, "Transfer group", [crew.member.id]
    )
    assert modules.messaging.leave_conversation(crew.owner.id, group2.id) is True
    participants = modules.messaging.get_participants(crew.member.id, group2.id)
    assert {p.user_id: p.role for p in participants} == {
        crew.member.id: ParticipantRole.OWNER
    }
    assert (
        modules.messaging.get_conversation(group2.id, crew.member.id).owner_id
        == crew.member.id
    )

    # Membership changes are delivered as system messages (asserted above),
    # not as gateway events: there is no group/conversation event type. Pin
    # the empty frame set so adding one is a deliberate contract change.
    assert capture.events == []


# ---------------------------------------------------------------------------
# Sending in a DM and a group, with the exact gateway frame
# ---------------------------------------------------------------------------


def test_group_send_over_http_and_gateway_frame(crew, test_client, modules, gateway):
    capture, broadcasts, _receipts = gateway
    group = modules.messaging.create_group(
        crew.owner.id, "Send group", [crew.member.id, crew.outsider.id]
    )

    response = _send(test_client, crew.member_token, group.id, "hello group")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["channel_id"] == str(group.id)
    assert body["author_id"] == str(crew.member.id)
    assert body["content"] == "hello group"

    _run_detached(broadcasts)
    frames = capture.frames(EventType.MESSAGE_CREATE)
    assert len(frames) == 1, frames
    data, recipients = frames[0]
    assert set(recipients) == _participant_ids(modules, group.id)
    assert data["id"] == body["id"]
    assert data["channel_id"] == str(group.id)
    assert data["author_id"] == str(crew.member.id)
    assert data["content"] == "hello group"
    # DM/group frames carry explicit null server scope and no viewer state.
    assert data["server_id"] is None
    assert data["guild_id"] is None
    assert data["read"] is False
    assert data["read_by"] == []
    assert data["status"] is None

    # Every participant can page it back; the outsider cannot (404).
    for user in (crew.owner, crew.member, crew.outsider):
        page = _messages(test_client, crew.token(user), group.id)
        assert page.status_code == 200, page.text
        assert body["id"] in {m["id"] for m in page.json()}
    denied = _messages(test_client, _token_of(modules, "nobody"), group.id)
    assert denied.status_code == 404


def _token_of(modules, name):
    user = _register(modules, name)
    return _login_token(modules, user)


# ---------------------------------------------------------------------------
# Read state per conversation
# ---------------------------------------------------------------------------


def test_per_conversation_read_state_and_ack_gateway(
    crew, test_client, modules, gateway
):
    capture, broadcasts, receipts = gateway
    group = modules.messaging.create_group(
        crew.owner.id, "Read state group", [crew.member.id]
    )
    first = _send(test_client, crew.owner_token, group.id, "one")
    second = _send(test_client, crew.owner_token, group.id, "two")
    assert first.status_code == second.status_code == 200
    latest_id = second.json()["id"]

    # Unread is per-member and mirrored by the aggregate endpoint.
    member_unread = _unread(test_client, crew.member_token, group.id)
    assert member_unread.status_code == 200
    assert member_unread.json() == {
        "channel_id": str(group.id),
        "unread_count": 2,
    }
    assert _aggregate_unread(test_client, crew.member_token)[str(group.id)] == 2

    ack = _ack(test_client, crew.member_token, group.id)
    assert ack.status_code == 200, ack.text
    # The cursor advance counts every row it passed (the group_created system
    # message included), while the unread badge excludes system messages --
    # both are pinned so neither number silently changes.
    assert ack.json() == {"success": True, "messages_marked": 3}

    _run_detached(broadcasts, receipts)
    acks = capture.frames(EventType.MESSAGE_ACK)
    assert len(acks) == 1
    ack_data, ack_recipients = acks[0]
    assert ack_data == {
        "channel_id": str(group.id),
        "user_id": str(crew.member.id),
        "message_id": None,
    }
    assert crew.member.id not in ack_recipients
    assert crew.owner.id in ack_recipients

    assert _unread(test_client, crew.member_token, group.id).json()["unread_count"] == 0
    assert str(group.id) not in _aggregate_unread(test_client, crew.member_token)
    last_read = _last_read(test_client, crew.member_token, group.id)
    assert last_read.status_code == 200
    assert last_read.json()["last_read_message_id"] == latest_id

    # Re-acking an already-read conversation is an idempotent no-op.
    assert _ack(test_client, crew.member_token, group.id).json() == {
        "success": True,
        "messages_marked": 0,
    }

    # Mark-unread rolls the cursor back and re-exposes unread messages.
    marked = _mark_unread(test_client, crew.member_token, group.id)
    assert marked.status_code == 200, marked.text
    assert marked.json()["unread_count"] >= 1
    assert _unread(test_client, crew.member_token, group.id).json()["unread_count"] >= 1


# ---------------------------------------------------------------------------
# Non-member refusal is existence-blind for every stored-state operation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("conversation_kind", ["dm", "group"])
def test_non_member_reads_and_mutations_are_existence_blind(
    crew, test_client, modules, conversation_kind, gateway
):
    _, broadcasts, receipts = gateway
    if conversation_kind == "dm":
        conversation_id = _create_dm(
            test_client, crew.owner_token, crew.member.id
        ).json()["id"]
        owner_token = crew.owner_token
    else:
        group = modules.messaging.create_group(
            crew.owner.id, "Blind group", [crew.member.id]
        )
        conversation_id = str(group.id)
        owner_token = crew.owner_token
    sent = _send(test_client, owner_token, conversation_id, "secret body")
    assert sent.status_code == 200
    message_id = sent.json()["id"]

    # Positive control: a participant really can read the body.
    assert sent.json()["content"] == "secret body"

    def assert_blind(real, missing, expected_status):
        assert real.status_code == expected_status, real.text
        assert missing.status_code == expected_status, missing.text
        assert real.json() == missing.json()

    token = crew.outsider_token
    # Message reads and per-message mutations.
    assert_blind(
        _messages(test_client, token, conversation_id),
        _messages(test_client, token, MISSING_ID),
        404,
    )
    assert_blind(
        test_client.get(
            f"{API}/channels/{conversation_id}/messages/{message_id}",
            headers=_headers(token),
        ),
        test_client.get(
            f"{API}/channels/{MISSING_ID}/messages/{message_id}",
            headers=_headers(token),
        ),
        404,
    )
    for method in ("patch", "delete"):
        real = getattr(test_client, method)(
            f"{API}/channels/{conversation_id}/messages/{message_id}",
            headers=_headers(token),
            **({"json": {"content": "x"}} if method == "patch" else {}),
        )
        missing = getattr(test_client, method)(
            f"{API}/channels/{MISSING_ID}/messages/{message_id}",
            headers=_headers(token),
            **({"json": {"content": "x"}} if method == "patch" else {}),
        )
        assert_blind(real, missing, 404)

    # Read state.
    assert_blind(
        _last_read(test_client, token, conversation_id),
        _last_read(test_client, token, MISSING_ID),
        404,
    )
    assert_blind(
        _ack(test_client, token, conversation_id),
        _ack(test_client, token, MISSING_ID),
        404,
    )
    assert_blind(
        _mark_unread(test_client, token, conversation_id),
        _mark_unread(test_client, token, MISSING_ID),
        404,
    )
    assert_blind(
        test_client.post(
            f"{API}/channels/{conversation_id}/messages/export",
            headers=_headers(token),
            json={"format": "json"},
        ),
        test_client.post(
            f"{API}/channels/{MISSING_ID}/messages/export",
            headers=_headers(token),
            json={"format": "json"},
        ),
        404,
    )

    # Sending: membership is required; access-denied is documented (403) and
    # must not differ between a real conversation and an absent id.
    assert_blind(
        _send(test_client, token, conversation_id, "intrusion"),
        _send(test_client, token, MISSING_ID, "intrusion"),
        403,
    )

    # The count/no-op surfaces reveal nothing: zero for both.
    real_unread = _unread(test_client, token, conversation_id)
    missing_unread = _unread(test_client, token, MISSING_ID)
    assert real_unread.status_code == missing_unread.status_code == 200
    assert (
        real_unread.json()["unread_count"] == missing_unread.json()["unread_count"] == 0
    )
    assert _aggregate_unread(test_client, token) == {}

    # Positive control for the export ordering fix: a real participant still
    # gets the product-level 403 (DM/group exports are not available), not the
    # non-member 404.
    participant_export = test_client.post(
        f"{API}/channels/{conversation_id}/messages/export",
        headers=_headers(owner_token),
        json={"format": "json"},
    )
    assert participant_export.status_code == 403
    assert participant_export.json()["error"]["message"] == (
        "Transcript export is not available in direct messages"
    )

    # This test only asserts refusals; discard the detached fan-out the
    # successful owner send scheduled instead of leaving it un-awaited.
    for collector in (broadcasts, receipts):
        while collector.coros:
            collector.coros.pop(0).close()


def test_unauthenticated_dm_and_conversation_routes_are_401(crew, test_client):
    assert test_client.get(f"{API}/users/@me/channels").status_code == 401
    assert (
        test_client.post(
            f"{API}/users/@me/channels", json={"recipient_id": str(crew.member.id)}
        ).status_code
        == 401
    )
    assert test_client.get(f"{API}/users/@me/unread").status_code == 401
    assert test_client.get(f"{API}/channels/{MISSING_ID}/messages").status_code == 401
    assert test_client.post(f"{API}/channels/{MISSING_ID}/messages").status_code == 401
