"""Bounded-work regression: one large interaction payload is serialized once.

``create_interaction`` used to fully serialize the attacker-influenced ``data``
twice: once in ``_validate_interaction_data`` for the byte-size gate and again
to build the plaintext that is encrypted/persisted.  Both calls used the
identical default ``json.dumps(data)`` representation, so the second full
encode of a ~50 KB payload was pure per-request waste.

The test counts ``json.dumps`` calls whose argument is the exact payload dict,
pins the count to one, and checks the persisted plaintext is still the exact
default representation (no compact-separator drift).
"""

import json
from unittest.mock import MagicMock

from src.core.applications.interactions import handler as handler_module
from src.core.applications.interactions.handler import InteractionHandler
from src.core.applications.models import InteractionType


def _large_but_valid_data():
    # ~1200 nodes / ~49 KB serialized: enough that a redundant full encode is
    # real work, but bounded and inside every production cap.
    return {
        "name": "single-serialization",
        "type": 1,
        "options": [{"name": f"o{i}", "value": "x" * 30} for i in range(25)],
        "resolved": {f"k{i}": "v" * 30 for i in range(1200)},
    }


def test_create_interaction_serializes_large_payload_once(monkeypatch):
    db = MagicMock()
    handler = InteractionHandler(db, {})
    data = _large_but_valid_data()

    real_dumps = json.dumps
    calls = []

    def counting_dumps(*args, **kwargs):
        calls.append((args, kwargs))
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(handler_module.json, "dumps", counting_dumps)
    monkeypatch.setattr(
        handler_module, "encrypt_data", lambda text, **kwargs: "enc:" + text
    )

    handler.create_interaction(
        application_id=1,
        interaction_type=InteractionType.APPLICATION_COMMAND,
        user_id=100,
        data=data,
    )

    payload_calls = [c for c in calls if c[0] and c[0][0] is data]
    assert len(payload_calls) == 1, (
        "create_interaction fully serialized the same large payload "
        f"{len(payload_calls)} times (expected exactly once)"
    )
    # Single derivation still encrypts/persists the exact default form.
    db.execute.assert_called_once()
    stored = db.execute.call_args.args[1][3]
    assert stored == "enc:" + real_dumps(data)
