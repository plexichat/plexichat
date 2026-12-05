"""Notification-payload server ids must cross the strict snowflake gate.

``data["server_id"]`` is envelope metadata carried by an upstream notification
event into the push delivery layer. ``send_push`` normalised it with a bare
``int()`` before calling ``get_notification_settings(user_id, server_id)`` --
the DB-backed preference check that gates whether a device push is allowed.
``int()`` launders non-canonical tokens into a *different* id (``"1_2"``->12,
``"٤٢"``->42, ``True``->1, ``5.9``->5, negatives and oversized values), so the
opt-out row of a different server is consulted before the push is sent. The
HTTP Snowflake validation on route ids does not cover this internal hop.
"""

from types import SimpleNamespace

import pytest

from src.core.push.manager.delivery import DeliveryMixin


class _Notifications:
    """Record the exact scope the push gate looked up."""

    def __init__(self, mobile_push=True):
        self.scopes = []
        self.mobile_push = mobile_push

    def get_notification_settings(self, user_id, server_id):
        self.scopes.append(server_id)
        return SimpleNamespace(mobile_push=self.mobile_push)


class _Manager(DeliveryMixin):
    """Delivery mixin with the token/transport I/O stubbed out."""

    def __init__(self, notifications):
        self._notifications = notifications

    def get_user_tokens(self, user_id, platform=None):
        return [{"token": "device-token", "platform": "web"}]


# (raw payload value, id a bare int() would hand to the settings DB lookup)
_HOSTILE_IDS = [
    ("1_2", 12),  # PEP-515 underscore -> a different server
    ("٤٢", 42),  # Arabic-Indic digits -> 42
    ("４２", 42),  # fullwidth digits -> 42
    (True, 1),  # bool -> user/server 1
    (5.9, 5),  # truncated float -> 5
    (2**70, 2**70),  # beyond the snowflake ceiling
    ("-5", -5),  # negative server id
]


@pytest.mark.parametrize("raw,laundered", _HOSTILE_IDS)
def test_hostile_server_id_never_reaches_settings_lookup(raw, laundered):
    notifications = _Notifications(mobile_push=False)
    manager = _Manager(notifications)

    result = manager.send_push(7, "title", "body", data={"server_id": raw})

    assert notifications.scopes == [], (
        f"server_id {raw!r} reached the push settings DB lookup as {laundered!r}"
    )
    assert result == 0


def test_canonical_server_id_still_reaches_settings_lookup():
    """The harness really exercises the lookup, so the sweep is non-vacuous."""
    notifications = _Notifications(mobile_push=False)
    manager = _Manager(notifications)

    assert manager.send_push(7, "t", "b", data={"server_id": "55"}) == 0
    assert notifications.scopes == [55]


def test_absent_server_id_keeps_global_scope():
    notifications = _Notifications(mobile_push=False)
    manager = _Manager(notifications)

    assert manager.send_push(7, "t", "b", data={"notice": "x"}) == 0
    assert notifications.scopes == [None]
