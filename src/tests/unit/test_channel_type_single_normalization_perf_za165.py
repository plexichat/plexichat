"""Regression: channel-type fallback is derived once per response conversion.

``_channel_to_response`` used to repeat the same allowlist-normalisation block
three times on the response hot path. After the first block an out-of-allowlist
type is already ``"text"``, so the following two checks were pure no-ops: the
same derivation was paid three times for every channel read. This pins that
the normalisation is written (and therefore executed) exactly once.
"""

import inspect
from types import SimpleNamespace

from src.api.routes.channels.helpers import _channel_to_response

_NORMALISATION_MARKER = 'logger.warning(f"Unknown channel type'


def _channel(channel_type):
    return SimpleNamespace(
        id=123456789,
        server_id=987654321,
        channel_type=channel_type,
        name="general",
        topic=None,
        position=0,
        category_id=None,
        nsfw=False,
        slowmode_seconds=0,
        read_receipts_enabled=True,
        created_at=1,
    )


def test_channel_type_normalisation_is_derived_once():
    # Scalar assertion: one derivation on the hot path, not a copy-pasted trio.
    assert inspect.getsource(_channel_to_response).count(_NORMALISATION_MARKER) == 1


def test_unknown_stored_type_still_falls_back_to_text():
    # Behaviour is preserved by the dedup: the single check keeps the fallback.
    assert _channel_to_response(_channel("bogus-type")).channel_type == "text"
