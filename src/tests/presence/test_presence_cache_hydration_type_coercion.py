"""Cached presence hydration must not coerce peer-written field types.

``presence:{user_id}`` is written into the shared tier by whichever sibling
worker resolved it and read back through ``_dict_to_presence``. That decoder
passed ``user_id`` / ``expires_at`` / ``last_seen`` / channel ids through
verbatim: a string/float/bool ``user_id`` hydrated an identity the cache key
never named (the bulk path keys results by the *requested* id), a non-finite
or string ``expires_at`` crashed the ``int()`` expiry gate in ``get_presence``
-- which sat OUTSIDE the try that purges corrupt entries -- on every read
(permanent 500), and string/float timestamps reached downstream comparisons
that cannot order them. The legitimate writers emit plain ints, so hydration
now requires them and raises; callers treat any raise as a cache miss.

Scalar/attribute assertions only; no sleeps.
"""

import pytest

import src.core.presence.manager.presence as presence_mod
from src.core.presence.manager.presence import PresenceMixin

pytestmark = pytest.mark.unit


def _manager():
    # ``_dict_to_presence`` / the expiry gate need no DB state.
    return PresenceMixin.__new__(PresenceMixin)


def _payload(**overrides):
    data = {
        "user_id": 42,
        "status": "online",
        "custom_status": {
            "text": "away",
            "emoji": None,
            "expires_at": 4102444800000,
            "created_at": 1700000000000,
        },
        "activity": None,
        "last_seen": 1700000000000,
        "updated_at": 1700000000000,
        "current_channel_id": 100,
        "current_server_id": 200,
    }
    data.update(overrides)
    return data


def _decode(data):
    return _manager()._dict_to_presence(data)


def test_well_formed_snapshot_still_hydrates():
    presence = _decode(_payload())
    assert presence.user_id == 42
    assert presence.last_seen == 1700000000000
    assert presence.current_channel_id == 100
    assert presence.custom_status is not None
    assert presence.custom_status.expires_at == 4102444800000


def test_minimal_snapshot_still_hydrates():
    # The standalone ``cache_presence`` writer shape.
    presence = _decode(
        {
            "user_id": 7,
            "status": "online",
            "custom_status": None,
            "activity": None,
            "last_seen": 1700000000000,
            "updated_at": 1700000000000,
            "current_channel_id": None,
            "current_server_id": None,
        }
    )
    assert presence.user_id == 7
    assert presence.custom_status is None
    assert presence.current_channel_id is None


@pytest.mark.parametrize(
    "bad", ["42", 42.9, 42.0, True, None, [42], float("nan"), 0, -1]
)
def test_coerced_user_id_rejected(bad):
    with pytest.raises((ValueError, KeyError, TypeError)):
        _decode(_payload(user_id=bad))


@pytest.mark.parametrize(
    "bad", ["1700000000000", 1700000000000.5, 1700000000000.0, True, float("inf"), -1]
)
def test_coerced_last_seen_rejected(bad):
    with pytest.raises(ValueError):
        _decode(_payload(last_seen=bad))


@pytest.mark.parametrize(
    "bad", ["4102444800000", 4102444800000.0, True, float("nan"), float("inf"), -1]
)
def test_coerced_custom_status_expiry_rejected(bad):
    data = _payload()
    data["custom_status"] = {**data["custom_status"], "expires_at": bad}
    with pytest.raises(ValueError):
        _decode(data)


@pytest.mark.parametrize("bad", ["100", 100.0, True, 0, -5])
def test_coerced_channel_id_rejected(bad):
    with pytest.raises(ValueError):
        _decode(_payload(current_channel_id=bad))


@pytest.mark.parametrize("bad", [[], "x", 5])
def test_non_object_nested_snapshot_rejected(bad):
    with pytest.raises(ValueError):
        _decode(_payload(custom_status=bad))
    with pytest.raises(ValueError):
        _decode(_payload(activity=bad))


class _FakeDB:
    def fetch_one(self, *args, **kwargs):
        return None


def test_corrupt_expiry_is_a_purged_miss_not_a_crash(monkeypatch):
    """A string/NaN ``expires_at`` used to crash ``get_presence`` before the
    try that purges corrupt entries; now it falls through to the DB path."""
    manager = _manager()
    manager._db = _FakeDB()
    deleted = []
    monkeypatch.setattr(
        presence_mod,
        "get_cached_presence",
        lambda uid: _payload(
            custom_status={
                "text": "x",
                "emoji": None,
                "expires_at": "not-a-timestamp",
                "created_at": 0,
            }
        ),
    )
    monkeypatch.setattr(
        presence_mod, "cache_delete", lambda key: deleted.append(key)
    )
    monkeypatch.setattr(presence_mod, "valkey_available", lambda: False)
    cleaned = []
    manager._cleanup_expired_custom_status = lambda uid: cleaned.append(uid)

    presence = manager.get_presence(42)

    # Corrupt entry purged, DB miss path served the offline default.
    assert deleted == ["presence:42"]
    assert cleaned == [42]
    assert presence.user_id == 42
    assert presence.last_seen == 0


def test_expired_plain_int_expiry_still_evicts(monkeypatch):
    manager = _manager()
    manager._db = _FakeDB()
    deleted = []
    monkeypatch.setattr(
        presence_mod,
        "get_cached_presence",
        lambda uid: _payload(
            custom_status={
                "text": "x",
                "emoji": None,
                "expires_at": 1,
                "created_at": 0,
            }
        ),
    )
    monkeypatch.setattr(
        presence_mod, "cache_delete", lambda key: deleted.append(key)
    )
    monkeypatch.setattr(presence_mod, "valkey_available", lambda: False)
    manager._cleanup_expired_custom_status = lambda uid: None
    monkeypatch.setattr(manager, "_get_timestamp", lambda: 1700000000000, raising=False)

    presence = manager.get_presence(42)

    assert deleted == ["presence:42"]
    assert presence.user_id == 42
