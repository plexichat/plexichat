"""Cached server hydration must not coerce peer-written field types.

``server:{server_id}`` is written into the shared tier by whichever sibling
worker resolved the server (sole writer: ``_server_to_dict``) and read back
through ``_dict_to_server``. That decoder passed ``id`` / ``owner_id`` /
counts / timestamps / ``deleted`` through verbatim: a string/float/bool
``owner_id`` hydrated an identity the cache key never named (and fails the
strict ``type(owner_id) is int`` ownership gates applied elsewhere), string
counts reached JSON serialization and downstream arithmetic verbatim, and
the string ``"false"`` for ``deleted`` is truthy. The legitimate writer
emits plain ints and a plain bool, so hydration now requires them and
raises; ``get_server`` treats any raise as a purged cache miss.

Scalar/attribute assertions only; no sleeps.
"""

import pytest

import src.core.servers.manager.server_ops as server_ops_mod
from src.core.servers.manager.converters import _dict_to_server, _server_to_dict
from src.core.servers.manager.server_ops import ServerOpsMixin
from src.core.servers.models import Server

pytestmark = pytest.mark.unit


def _payload(**overrides):
    data = _server_to_dict(
        Server(
            id=123,
            name="guild",
            owner_id=42,
            created_at=1700000000000,
            updated_at=1700000001000,
            description=None,
            icon_path=None,
            banner_path=None,
            default_role_id=7,
            default_channel_id=100,
            system_channel_id=200,
            verification_level=2,
            default_message_notifications=1,
            max_reactions_per_message=20,
            member_count=9,
            channel_count=3,
            role_count=4,
            deleted=False,
            deleted_at=None,
            metadata={"tier": 1},
        )
    )
    data.update(overrides)
    return data


def test_well_formed_snapshot_still_hydrates():
    server = _dict_to_server(_payload())
    assert server.id == 123
    assert server.owner_id == 42
    assert server.member_count == 9
    assert server.created_at == 1700000000000
    assert server.deleted is False
    assert server.default_channel_id == 100
    assert server.metadata == {"tier": 1}


def test_minimal_snapshot_still_hydrates():
    server = _dict_to_server(
        {
            "id": 5,
            "name": "mini",
            "owner_id": 9,
            "created_at": 0,
            "updated_at": 0,
        }
    )
    assert server.id == 5
    assert server.owner_id == 9
    assert server.member_count == 0
    assert server.max_reactions_per_message == 20
    assert server.deleted is False
    assert server.default_channel_id is None


@pytest.mark.parametrize("bad", ["123", 123.9, 123.0, True, None, [123], float("nan"), 0, -1])
def test_coerced_id_rejected(bad):
    with pytest.raises((ValueError, KeyError, TypeError)):
        _dict_to_server(_payload(id=bad))


@pytest.mark.parametrize("bad", ["42", 42.0, True, None, 0, -7, float("inf")])
def test_coerced_owner_id_rejected(bad):
    with pytest.raises((ValueError, KeyError, TypeError)):
        _dict_to_server(_payload(owner_id=bad))


@pytest.mark.parametrize("field", ["member_count", "channel_count", "role_count"])
@pytest.mark.parametrize("bad", ["9", 9.5, 9.0, True, None, -1, float("nan")])
def test_coerced_count_rejected(field, bad):
    with pytest.raises(ValueError):
        _dict_to_server(_payload(**{field: bad}))


@pytest.mark.parametrize("bad", ["1700000000000", 1700000000000.0, True, -1])
def test_coerced_created_at_rejected(bad):
    with pytest.raises(ValueError):
        _dict_to_server(_payload(created_at=bad))


@pytest.mark.parametrize("bad", ["100", 100.0, True, 0, -5])
def test_coerced_optional_channel_id_rejected(bad):
    with pytest.raises(ValueError):
        _dict_to_server(_payload(default_channel_id=bad))
    with pytest.raises(ValueError):
        _dict_to_server(_payload(system_channel_id=bad))


@pytest.mark.parametrize("bad", ["false", "true", 0, 1, None, [], 0.0])
def test_non_bool_deleted_rejected(bad):
    with pytest.raises(ValueError):
        _dict_to_server(_payload(deleted=bad))


@pytest.mark.parametrize("bad", [[], "x", 5, True])
def test_non_object_metadata_rejected(bad):
    with pytest.raises(ValueError):
        _dict_to_server(_payload(metadata=bad))


@pytest.mark.parametrize("bad", [[], "x", 5, None])
def test_non_object_snapshot_rejected(bad):
    with pytest.raises(ValueError):
        _dict_to_server(bad)


class _FakeDB:
    def fetch_one(self, *args, **kwargs):
        return None


def test_corrupt_entry_is_a_purged_miss_not_a_crash(monkeypatch):
    """``get_server`` returned ``_dict_to_server(cached)`` bare, so a
    corrupt entry raised (or hydrated coerced types) on every read until
    TTL expiry; now it purges the entry and falls through to the DB."""
    manager = ServerOpsMixin.__new__(ServerOpsMixin)
    manager._db = _FakeDB()
    manager._is_member = lambda server_id, user_id: True
    deleted = []
    monkeypatch.setattr(server_ops_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(
        server_ops_mod, "cache_get", lambda key: _payload(owner_id="42")
    )
    monkeypatch.setattr(
        server_ops_mod, "cache_delete", lambda key: deleted.append(key)
    )

    result = manager.get_server(123, 42)

    assert deleted == ["server:123"]
    # DB miss path served, no exception escaped hydration.
    assert result is None
