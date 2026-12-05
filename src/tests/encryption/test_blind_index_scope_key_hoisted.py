"""Content-token blind indexing derives its scope key once per fan-out.

``MessageRepository.content_token_indexes`` blind-indexes every searchable
word of a message with the SAME scope (``message_content``). The per-scope
BLAKE2b subkey -- ``blake2b(root_key, key=scope)`` -- is an invariant of that
one call: it does not depend on the token. Deriving it once per token wastes
one keyed hash per word on every message send/edit and every search query.

This test counts those derivations for an N-token message. Before the hoist
it observes N; after the hoist it observes exactly one, while the produced
indexes stay byte-for-byte identical.

Run with::

    pytest src/tests/encryption/test_blind_index_scope_key_hoisted.py -q -n 0
"""

from types import SimpleNamespace

import pytest

from src.utils.encryption.core.blind_index import BlindIndexMixin
from src.core.messaging.repositories.message import (
    MessageRepository,
    tokenize_search_words,
)

pytestmark = pytest.mark.unit

_SCOPE = "message_content"
_ROOT_KEY = b"R" * 32
_TEXT = "alpha beta gamma delta epsilon zeta eta theta"


def _mixin():
    m = object.__new__(BlindIndexMixin)
    m.keyring = SimpleNamespace(get_blind_index_root_key=lambda: _ROOT_KEY)
    return m


def _expected_indexes():
    """Indexes under the real (unpatched) computation, for value parity."""
    m = _mixin()
    return [m.blind_index(token, _SCOPE) for token in tokenize_search_words(_TEXT)]


def test_content_token_indexes_derives_scope_key_once(monkeypatch):
    import src.utils.encryption as enc
    import src.utils.encryption.core.blind_index as bimod

    expected = _expected_indexes()
    assert len(expected) > 1

    counter = {"derive": 0, "data": 0}
    real_blake2b = bimod.hashlib.blake2b

    def counting_blake2b(data, **kwargs):
        key = kwargs.get("key")
        if key == _SCOPE.encode("utf-8"):
            counter["derive"] += 1
        elif key is not None and len(key) == 32:
            counter["data"] += 1
        return real_blake2b(data, **kwargs)

    monkeypatch.setattr(bimod.hashlib, "blake2b", counting_blake2b)
    monkeypatch.setattr(enc, "_get_manager", _mixin)

    got = MessageRepository.content_token_indexes(None, _TEXT)

    assert got == expected, "hoist must not change any blind index"
    # Before the fix this is N (one derivation per token). Hoisting the
    # loop-invariant subkey makes it exactly one for the whole fan-out.
    assert counter["derive"] == 1, counter
    assert counter["data"] == len(expected), counter
