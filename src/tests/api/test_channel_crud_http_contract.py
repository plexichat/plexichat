"""Channel CRUD HTTP contract pinned with three users.

Everything here goes through the real FastAPI app wired to the real server
manager (see ``_conftest/api_fixtures.py``); the statuses asserted are the
routes' own, not a stubbed permission layer.

Principals:

* ``owner`` -- server owner (implicit all permissions),
* ``holder`` -- member holding a role with ``channels.manage``,
* ``member`` -- plain member (``channels.view`` only),
* ``outsider`` -- authenticated user who is not a member of the server.

Pinned contract:

* create requires server-scoped ``channels.manage`` (a plain member is 403,
  a non-member 404, a malformed server id 400) and validates name, type, topic
  and slowmode bounds with exact 400s; ``channel_type`` is resolved against
  the four creatable server types, so DM / group-DM / thread / notes values
  fall back to ``text`` and never mint a conversation channel through this
  route;
* new channels take the next global position and the list endpoint returns
  them ordered by position (category membership does not reorder them);
  ``PATCH position`` is a real update, bounded and permission-gated;
* update/delete require server-scoped ``channels.manage``: a per-channel
  override grant does not authorize them, a member who may edit a topic is
  still the same principal who may rename, and an invalid rename is a 400
  while a valid topic edit succeeds;
* delete removes the channel and its messages from every HTTP surface, and
  the deleted channel answers exactly like an id that never existed
  (existence-blind) for owners, members and outsiders alike;
* ``CHANNEL_CREATE`` / ``CHANNEL_UPDATE`` / ``CHANNEL_DELETE`` gateway frames
  carry the exact HTTP representation and the exact audience (viewers of the
  channel, actor excluded, non-viewers and outsiders excluded).

Run with: pytest src/tests/api/test_channel_crud_http_contract.py -q -n 0
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from unittest.mock import patch

import pytest

import src.api.websocket as ws_module
from src.utils import encryption

pytestmark = [pytest.mark.api]

API = "/api/v1"
PASSWORD = "TestPassword123!"
#: A well-formed snowflake that is never allocated in these tests.
GHOST = 987654321012345678


# ---------------------------------------------------------------------------
# World and helpers
# ---------------------------------------------------------------------------


def _login_headers(modules, user) -> dict[str, str]:
    with patch.object(encryption, "verify_password", return_value=True):
        result = modules.auth.login(user.username, PASSWORD)
    return {"Authorization": f"Bearer {result.token}"}


@dataclass
class _World:
    modules: object
    server: object
    owner: object
    holder: object
    member: object
    outsider: object
    headers: dict = field(default_factory=dict)

    @property
    def channels_url(self) -> str:
        return f"{API}/servers/{self.server.id}/channels"

    def channel_url(self, channel_id) -> str:
        return f"{API}/channels/{channel_id}"

    def request(self, client, principal, method, path, json=None):
        return client.request(method, path, headers=self.headers[principal], json=json)


@pytest.fixture
def world(modules, user_pool) -> _World:
    servers = modules.servers
    owner = user_pool.get_user()
    holder = user_pool.get_user()
    member = user_pool.get_user()
    outsider = user_pool.get_user()

    server = servers.create_server(owner.id, f"Channel HTTP {uuid.uuid4().hex[:6]}")
    servers.add_member(server.id, holder.id)
    servers.add_member(server.id, member.id)
    role = servers.create_role(
        owner.id, server.id, "Channel Mod", permissions={"channels.manage": True}
    )
    servers.assign_role(owner.id, server.id, holder.id, role.id)

    return _World(
        modules=modules,
        server=server,
        owner=owner,
        holder=holder,
        member=member,
        outsider=outsider,
        headers={
            "owner": _login_headers(modules, owner),
            "holder": _login_headers(modules, holder),
            "member": _login_headers(modules, member),
            "outsider": _login_headers(modules, outsider),
        },
    )


def _assert_status(response, expected: int, label: str) -> None:
    assert response.status_code == expected, (
        f"{label}: expected {expected}, got {response.status_code}: {response.text}"
    )


def _error(response) -> dict:
    return response.json()["error"]


def _create(world, client, principal, **body):
    return world.request(client, principal, "POST", world.channels_url, body)


# ---------------------------------------------------------------------------
# Create: permission and validation
# ---------------------------------------------------------------------------


def test_create_requires_server_scoped_manage(test_client, world) -> None:
    """Only a server-wide ``channels.manage`` holder (or owner) may create."""
    denied = _create(world, test_client, "member", name="member-made")
    _assert_status(denied, 403, "plain member creates")
    assert _error(denied) == {"code": 403, "message": "Access denied"}

    # A non-member cannot even see the server.
    _assert_status(
        _create(world, test_client, "outsider", name="outsider-made"),
        404,
        "outsider creates",
    )

    _assert_status(
        world.request(
            test_client,
            "owner",
            "POST",
            f"{API}/servers/not-a-number/channels",
            {"name": "bad-server"},
        ),
        400,
        "malformed server id",
    )
    _assert_status(
        world.request(
            test_client,
            "owner",
            "POST",
            f"{API}/servers/{GHOST}/channels",
            {"name": "ghost-server"},
        ),
        404,
        "missing server",
    )

    holder_response = _create(world, test_client, "holder", name="holder-made")
    _assert_status(holder_response, 200, "channels.manage holder creates")
    owner_response = _create(world, test_client, "owner", name="owner-made")
    _assert_status(owner_response, 200, "owner creates")


def test_create_response_is_the_exact_channel_resource(test_client, world) -> None:
    """200 returns the documented resource, with stringified snowflakes."""
    response = _create(
        world,
        test_client,
        "holder",
        name="My Channel Name",
        topic="hello",
        slowmode_seconds=30,
        nsfw=True,
        read_receipts_enabled=False,
    )
    _assert_status(response, 200, "create")
    body = response.json()

    assert set(body) == {
        "id",
        "server_id",
        "name",
        "channel_type",
        "topic",
        "position",
        "category_id",
        "nsfw",
        "slowmode_seconds",
        "read_receipts_enabled",
        "created_at",
        "notification_muted",
        "notification_muted_until",
        "recipient_id",
        "recipient",
    }
    assert body["server_id"] == str(world.server.id)
    assert isinstance(body["id"], str) and body["id"].isdigit()
    # The core normalises text-channel names to lower-case hyphens.
    assert body["name"] == "my-channel-name"
    assert body["channel_type"] == "text"
    assert body["topic"] == "hello"
    assert body["nsfw"] is True
    assert body["slowmode_seconds"] == 30
    assert body["read_receipts_enabled"] is False
    assert body["category_id"] is None
    assert body["recipient_id"] is None and body["recipient"] is None
    assert isinstance(body["created_at"], int)


@pytest.mark.parametrize(
    "label,body",
    [
        ("empty name", {"name": ""}),
        ("blank name", {"name": "   "}),
        ("punctuation-only name", {"name": "!!!"}),
        ("name over 100", {"name": "a" * 101}),
        ("control char in name", {"name": "bad\u0000name"}),
        ("topic over 1024", {"name": "topic-long", "topic": "t" * 1025}),
        ("slowmode below range", {"name": "slow-low", "slowmode_seconds": -1}),
        ("slowmode above range", {"name": "slow-high", "slowmode_seconds": 21601}),
    ],
)
def test_create_rejects_invalid_channel_data_with_400(
    test_client, world, label, body
) -> None:
    response = _create(world, test_client, "owner", **body)
    assert response.status_code == 400, f"{label}: {response.text}"


def test_create_accepts_boundary_values(test_client, world) -> None:
    """The inclusive edges of name, topic and slowmode are accepted."""
    response = _create(
        world,
        test_client,
        "owner",
        name="a" * 100,
        topic="t" * 1024,
        slowmode_seconds=21600,
    )
    _assert_status(response, 200, "boundary values")
    body = response.json()
    assert body["name"] == "a" * 100
    assert body["topic"] == "t" * 1024
    assert body["slowmode_seconds"] == 21600


def test_create_category_must_exist_in_the_same_server(test_client, world) -> None:
    _assert_status(
        _create(
            world,
            test_client,
            "owner",
            name="ghost-category",
            category_id=str(GHOST),
        ),
        404,
        "create in a missing category",
    )


def test_dm_and_thread_types_are_not_creatable_through_the_server_route(
    test_client, world
) -> None:
    """Non-server conversation types fall back to text; no DM/thread is minted."""
    for requested in ("dm", "group_dm", "notes", "thread"):
        response = _create(
            world,
            test_client,
            "owner",
            name=f"type-{requested}",
            channel_type=requested,
        )
        _assert_status(response, 200, f"create channel_type={requested}")
        assert response.json()["channel_type"] == "text"

    # An unknown value follows the same documented fallback.
    response = _create(
        world, test_client, "owner", name="type-bogus", channel_type="bogus"
    )
    _assert_status(response, 200, "create unknown type")
    assert response.json()["channel_type"] == "text"

    # A real server type is preserved.
    response = _create(
        world, test_client, "owner", name="voice-room", channel_type="voice"
    )
    _assert_status(response, 200, "create voice")
    assert response.json()["channel_type"] == "voice"

    listing = world.request(test_client, "owner", "GET", world.channels_url)
    _assert_status(listing, 200, "list channels")
    assert {row["channel_type"] for row in listing.json()} <= {
        "text",
        "voice",
        "announcement",
        "stage",
    }


# ---------------------------------------------------------------------------
# Position and category ordering
# ---------------------------------------------------------------------------


def test_position_updates_reorder_the_channel_list(test_client, world) -> None:
    """New channels take the next position; PATCH position reorders them."""
    servers = world.modules.servers
    category = servers.create_category(world.owner.id, world.server.id, "Topics")

    first = _create(world, test_client, "owner", name="first")
    second = _create(world, test_client, "owner", name="second")
    third = _create(
        world, test_client, "owner", name="third", category_id=str(category.id)
    )
    for response in (first, second, third):
        _assert_status(response, 200, "create for ordering")
    first, second, third = (r.json() for r in (first, second, third))
    assert first["position"] < second["position"] < third["position"]
    assert third["category_id"] == str(category.id)

    def listed_ids():
        response = world.request(test_client, "member", "GET", world.channels_url)
        _assert_status(response, 200, "list")
        rows = response.json()
        positions = [row["position"] for row in rows]
        assert positions == sorted(positions)
        return [row["id"] for row in rows]

    assert listed_ids()[1:] == [first["id"], second["id"], third["id"]]

    # Move the first channel above everything else: the list follows.
    moved = world.request(
        test_client,
        "holder",
        "PATCH",
        world.channel_url(first["id"]),
        {"position": third["position"] + 1},
    )
    _assert_status(moved, 200, "position update")
    assert moved.json()["position"] == third["position"] + 1
    order = listed_ids()
    assert order[-1] == first["id"]

    # Negative positions are rejected by the request schema.
    _assert_status(
        world.request(
            test_client,
            "holder",
            "PATCH",
            world.channel_url(first["id"]),
            {"position": -1},
        ),
        400,
        "negative position",
    )
    # Position updates are permission-gated like every other channel write.
    _assert_status(
        world.request(
            test_client,
            "member",
            "PATCH",
            world.channel_url(first["id"]),
            {"position": 0},
        ),
        403,
        "member moves a channel",
    )


# ---------------------------------------------------------------------------
# Update: server-scoped authorization and per-field validation
# ---------------------------------------------------------------------------


def test_update_requires_server_scoped_manage(test_client, world) -> None:
    """A per-channel override grant does not authorize channel edits."""
    servers = world.modules.servers
    channel = servers.create_channel(
        world.owner.id, world.server.id, f"update-{uuid.uuid4().hex[:6]}"
    )
    url = world.channel_url(channel.id)

    renamed = world.request(
        test_client, "holder", "PATCH", url, {"name": "holder-renamed"}
    )
    _assert_status(renamed, 200, "channels.manage holder renames")
    assert renamed.json()["name"] == "holder-renamed"

    for principal in ("member", "outsider"):
        response = world.request(
            test_client, principal, "PATCH", url, {"topic": "nope"}
        )
        _assert_status(response, 403, f"{principal} edits")
        assert _error(response) == {
            "code": 403,
            "message": "Channel access denied",
        }

    # Grant channels.manage to the plain member in THIS channel only.
    servers.set_channel_override(
        world.owner.id,
        channel.id,
        "member",
        world.member.id,
        allow={"channels.manage": True, "channels.view": True},
    )
    assert servers.get_permissions(world.member.id, world.server.id, channel.id).get(
        "channels.manage"
    )
    assert not servers.get_permissions(world.member.id, world.server.id).get(
        "channels.manage"
    )

    response = world.request(
        test_client, "member", "PATCH", url, {"name": "override-renamed"}
    )
    _assert_status(response, 403, "channel-scoped manage holder edits")
    assert servers.get_channel(channel.id, world.owner.id).name != "override-renamed"

    # A missing channel is 404 for a manager, and identical for everyone
    # who is allowed to know it does not exist.
    _assert_status(
        world.request(
            test_client,
            "holder",
            "PATCH",
            world.channel_url(GHOST),
            {"name": "x"},
        ),
        404,
        "patch missing channel",
    )


def test_update_validates_each_field_and_keeps_stored_values_on_400(
    test_client, world
) -> None:
    """The permission holder may edit a topic but not rename to bad input."""
    servers = world.modules.servers
    channel = servers.create_channel(
        world.owner.id, world.server.id, f"fields-{uuid.uuid4().hex[:6]}"
    )
    url = world.channel_url(channel.id)

    topic = world.request(
        test_client, "holder", "PATCH", url, {"topic": "a valid topic"}
    )
    _assert_status(topic, 200, "holder edits the topic")
    assert topic.json()["topic"] == "a valid topic"

    for body in (
        {"name": "   "},
        {"name": "!!!"},
        {"name": "a" * 101},
        {"name": "bad\u0000name"},
        {"topic": "t" * 1025},
        {"slowmode_seconds": 21601},
    ):
        response = world.request(test_client, "holder", "PATCH", url, body)
        _assert_status(response, 400, f"invalid update {body}")

    stored = world.request(test_client, "holder", "GET", url)
    _assert_status(stored, 200, "read back after rejected updates")
    assert stored.json()["name"] == channel.name
    assert stored.json()["topic"] == "a valid topic"


# ---------------------------------------------------------------------------
# Delete and existence-blindness
# ---------------------------------------------------------------------------


def test_delete_removes_channel_and_messages_and_is_existence_blind(
    test_client, world
) -> None:
    servers = world.modules.servers
    channel = servers.create_channel(
        world.owner.id, world.server.id, f"delete-{uuid.uuid4().hex[:6]}"
    )
    sent = servers.send_channel_message(world.owner.id, channel.id, "delete me")
    url = world.channel_url(channel.id)

    _assert_status(
        world.request(test_client, "member", "DELETE", url),
        403,
        "member deletes",
    )
    _assert_status(
        world.request(test_client, "owner", "GET", f"{url}/messages"),
        200,
        "messages readable before delete",
    )

    deleted = world.request(test_client, "holder", "DELETE", url)
    _assert_status(deleted, 200, "channels.manage holder deletes")
    assert deleted.json() == {"success": True}

    # The channel is gone from the listing.
    listing = world.request(test_client, "owner", "GET", world.channels_url)
    _assert_status(listing, 200, "list after delete")
    assert str(channel.id) not in {row["id"] for row in listing.json()}

    # Every channel surface answers exactly like a never-existing id.
    for principal in ("owner", "member", "outsider"):
        ghost_get = world.request(
            test_client, principal, "GET", world.channel_url(GHOST)
        )
        real_get = world.request(test_client, principal, "GET", url)
        _assert_status(real_get, 404, f"{principal} GET deleted")
        assert (
            real_get.json()
            == ghost_get.json()
            == {"error": {"code": 404, "message": "Channel not found"}}
        )
        for method, body in (("PATCH", {"name": "x"}), ("DELETE", None)):
            ghost = world.request(
                test_client, principal, method, world.channel_url(GHOST), body
            )
            real = world.request(test_client, principal, method, url, body)
            _assert_status(real, 404, f"{principal} {method} deleted")
            assert real.json() == ghost.json()
        ghost_history = world.request(
            test_client, principal, "GET", f"{world.channel_url(GHOST)}/topic-history"
        )
        real_history = world.request(
            test_client, principal, "GET", f"{url}/topic-history"
        )
        _assert_status(real_history, 404, f"{principal} topic history deleted")
        assert real_history.json() == ghost_history.json()

    # The channel's messages are gone from the HTTP surface too, with the
    # same 404 an id that never existed produces.
    messages = world.request(test_client, "owner", "GET", f"{url}/messages")
    _assert_status(messages, 404, "message list after delete")
    assert _error(messages) == {"code": 404, "message": "Channel not found"}

    real_message = world.request(
        test_client, "owner", "GET", f"{API}/messages/{sent.id}"
    )
    ghost_message = world.request(
        test_client, "owner", "GET", f"{API}/messages/{GHOST}"
    )
    _assert_status(real_message, 404, "message after delete")
    assert real_message.json() == ghost_message.json()


def test_live_unviewable_channel_is_403_while_topic_history_is_blind(
    test_client, world
) -> None:
    """An existing but unviewable channel is distinguishable on CRUD (403),
    while topic history is existence-blind (404), as documented."""
    servers = world.modules.servers
    channel = servers.create_channel(
        world.owner.id, world.server.id, f"private-{uuid.uuid4().hex[:6]}"
    )
    servers.set_channel_override(
        world.owner.id,
        channel.id,
        "member",
        world.member.id,
        allow={},
        deny={"channels.view": True},
    )
    url = world.channel_url(channel.id)

    for principal in ("member", "outsider"):
        for method, body in (("GET", None), ("PATCH", {"name": "x"}), ("DELETE", None)):
            response = world.request(test_client, principal, method, url, body)
            _assert_status(response, 403, f"{principal} {method} unviewable")
            assert _error(response) == {
                "code": 403,
                "message": "Channel access denied",
            }
        history = world.request(test_client, principal, "GET", f"{url}/topic-history")
        _assert_status(history, 404, f"{principal} topic history unviewable")
        assert _error(history) == {"code": 404, "message": "Channel not found"}


# ---------------------------------------------------------------------------
# Gateway frames
# ---------------------------------------------------------------------------


class _Recorder:
    """Dispatcher stand-in recording exactly what the gateway would send."""

    def __init__(self):
        self.events = []
        self._changed = threading.Condition()

    async def dispatch_event(self, event, user_ids):
        with self._changed:
            self.events.append((event.event_type, event.data, list(user_ids)))
            self._changed.notify_all()

    def wait_for(self, count: int, timeout: float = 10.0):
        with self._changed:
            assert self._changed.wait_for(
                lambda: len(self.events) >= count, timeout=timeout
            ), f"expected {count} gateway frame(s), got {len(self.events)}"
        return self.events[count - 1]

    def frames(self, event_type):
        return [event for event in self.events if event[0] == event_type]


@pytest.fixture
def gateway(monkeypatch):
    recorder = _Recorder()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)
    return recorder


def test_gateway_channel_frames_payload_and_audience_exact(
    test_client, world, gateway
) -> None:
    from src.core.events.types import EventType

    created = _create(world, test_client, "owner", name="gateway-channel")
    _assert_status(created, 200, "create for gateway")
    body = created.json()
    event_type, data, audience = gateway.wait_for(1)
    assert event_type == EventType.CHANNEL_CREATE
    assert data == body
    assert sorted(audience) == sorted([world.holder.id, world.member.id])
    assert world.owner.id not in audience  # actor
    assert world.outsider.id not in audience  # non-member

    updated = world.request(
        test_client,
        "holder",
        "PATCH",
        world.channel_url(body["id"]),
        {"topic": "gateway topic"},
    )
    _assert_status(updated, 200, "update for gateway")
    event_type, data, audience = gateway.wait_for(2)
    assert event_type == EventType.CHANNEL_UPDATE
    assert data == updated.json()
    assert sorted(audience) == sorted([world.owner.id, world.member.id])
    assert world.holder.id not in audience  # actor

    # A member who cannot view the channel is not in the audience.
    world.modules.servers.set_channel_override(
        world.owner.id,
        int(body["id"]),
        "member",
        world.member.id,
        allow={},
        deny={"channels.view": True},
    )
    renamed = world.request(
        test_client,
        "holder",
        "PATCH",
        world.channel_url(body["id"]),
        {"name": "gateway-renamed"},
    )
    _assert_status(renamed, 200, "update after view revoke")
    event_type, data, audience = gateway.wait_for(3)
    assert event_type == EventType.CHANNEL_UPDATE
    assert data == renamed.json()
    assert audience == [world.owner.id]

    deleted = world.request(
        test_client, "holder", "DELETE", world.channel_url(body["id"])
    )
    _assert_status(deleted, 200, "delete for gateway")
    event_type, data, audience = gateway.wait_for(4)
    assert event_type == EventType.CHANNEL_DELETE
    assert data == {
        "id": body["id"],
        "server_id": str(world.server.id),
    }
    assert audience == [world.owner.id]
