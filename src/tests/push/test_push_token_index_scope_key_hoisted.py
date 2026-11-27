"""Push device fan-out derives the token blind-index scope key once.

``PushManager.send_push`` blind-indexes every device token under the same
``push_token`` scope. ``blind_index`` re-derives the keyed BLAKE2b subkey
``blake2b(root_key, key=scope)`` on every call, although that subkey is an
invariant of the root key and the constant scope -- it never depends on the
token. An N-device fan-out therefore paid N identical scope derivations on
top of the N (necessary) per-token hashes.

This pins the hoist: the scope derivation runs exactly once per fan-out while
every produced index stays byte-for-byte identical to the un-hoisted value.

Run with::

    pytest src/tests/push/test_push_token_index_scope_key_hoisted.py -q -n 0
"""

from types import SimpleNamespace

import pytest

import src.utils.encryption as enc
import src.utils.encryption.core.blind_index as bimod
from src.core.push.manager.base import PUSH_TOKEN_BLIND_INDEX_SCOPE
from src.core.push.manager.delivery import DeliveryMixin
from src.core.push.manager.tokens import TokenMixin
from src.utils.encryption.core.blind_index import BlindIndexMixin

pytestmark = pytest.mark.unit

_ROOT_KEY = b"R" * 32
_USER_ID = 7


class _FakeDB:
    def __init__(self):
        self.updates = []

    def execute(self, sql, params=()):
        self.updates.append((sql, params))


class _FanoutManager(TokenMixin, DeliveryMixin):
    """Real ``send_push`` and real ``_token_blind_index``; no network."""

    def __init__(self, tokens):
        self._db = _FakeDB()
        self._notifications = None
        self._tokens = tokens

    def get_user_tokens(self, user_id, platform=None):
        return list(self._tokens)

    def _get_timestamp(self):
        return 1000

    def _send_fcm(self, token, title, body, data, push_config, priority="high"):
        return True


def _mixin():
    m = object.__new__(BlindIndexMixin)
    m.keyring = SimpleNamespace(get_blind_index_root_key=lambda: _ROOT_KEY)
    return m


def _tokens(count):
    return [
        {"token": f"tok{i}", "platform": "android"} for i in range(count)
    ]


def test_fanout_derives_scope_key_once_and_indexes_unchanged(monkeypatch):
    # Value parity: what the real (unpatched) blind_index produces per token.
    expected = [_mixin().blind_index(rec["token"], PUSH_TOKEN_BLIND_INDEX_SCOPE)
                for rec in _tokens(5)]
    assert len(expected) == 5

    monkeypatch.setattr(enc, "_get_manager", _mixin)

    counter = {"derive": 0, "data": 0}
    real_blake2b = bimod.hashlib.blake2b

    def counting_blake2b(data, **kwargs):
        key = kwargs.get("key")
        if key == PUSH_TOKEN_BLIND_INDEX_SCOPE.encode("utf-8"):
            counter["derive"] += 1
        elif key is not None and len(key) == 32:
            counter["data"] += 1
        return real_blake2b(data, **kwargs)

    monkeypatch.setattr(bimod.hashlib, "blake2b", counting_blake2b)

    recs = _tokens(5)
    mgr = _FanoutManager(recs)
    assert mgr.send_push(_USER_ID, "title", "body") == 5

    # Pre-fix: one scope derivation per token (5). Post-fix: exactly one.
    assert counter["derive"] == 1, counter
    # The necessary per-token data hashes still happen exactly once each.
    assert counter["data"] == 5, counter

    # The stored indexes are byte-for-byte the un-hoisted blind indexes.
    stored = [params[1] for _sql, params in mgr._db.updates]
    assert stored == expected, (stored, expected)
