"""WORKBOOK_UPDATE fan-out must re-authorize its snapshot audience LIVE.

``SumManager._emit_update`` resolves the viewer audience from the workbook row
at mutation time and passes it to ``emit_workbook_update`` as an explicit
snapshot. WORKBOOK_UPDATE is a scope-less gateway frame (no server/channel
id), so the dispatcher's live gate and RESUME replay cannot re-check it. A
viewer whose grant / server membership was revoked between the snapshot and
the actual send must not receive the frame (which can carry a private comment
body). The re-check belongs at the delivery boundary in the emitter.
"""

import pytest

from src.core.events import gateway_emit

pytestmark = pytest.mark.unit


class _FakeSumManager:
    def __init__(self, allowed):
        self._allowed = set(allowed)

    def get_workbook(self, user_id, workbook_id):
        if user_id in self._allowed:
            return {"id": str(workbook_id)}
        raise RuntimeError("viewer no longer has workbook access")


@pytest.fixture
def captured(monkeypatch):
    from src.core import events

    seen = []
    monkeypatch.setattr(events, "is_setup", lambda: True)
    monkeypatch.setattr(
        events, "dispatch", lambda event, **kw: seen.append((event, kw))
    )
    return seen


def test_revoked_viewer_is_withheld_at_delivery(monkeypatch, captured):
    # Snapshot captured at mutation time: both users still had access then.
    snapshot = [101, 202]
    # By delivery time 202's grant was revoked; the authoritative store denies.
    monkeypatch.setattr(
        "src.core.suite.sum.get_manager", lambda: _FakeSumManager({101})
    )

    gateway_emit.emit_workbook_update(
        9001, 7, 101, {"kind": "comment", "body": "private"}, user_ids=snapshot
    )

    assert len(captured) == 1
    assert captured[0][1]["user_ids"] == [101]


def test_all_viewers_withheld_when_authority_raises(monkeypatch, captured):
    class _Broken:
        def get_workbook(self, user_id, workbook_id):
            raise RuntimeError("authoritative store unavailable")

    monkeypatch.setattr("src.core.suite.sum.get_manager", lambda: _Broken())

    gateway_emit.emit_workbook_update(9001, 8, 101, {}, user_ids=[101, 202])

    assert captured == []
