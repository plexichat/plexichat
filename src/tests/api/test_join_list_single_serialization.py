"""GET /Join/list derives each connection's client projection once per response.

The handler used to build the same serialized connection twice -- once for the
legacy ``Joins`` key and again for ``connections`` -- so every list request ran
``_serialize_join`` twice per row (snowflake-id stringification plus the
client-contract projection). It now serializes each row once and reuses that
result for both keys; the emitted JSON is unchanged.
"""

import asyncio

import src.api.routes.join as join_module


class _Manager:
    def __init__(self, connections):
        self._connections = connections

    def list_connections(self, status):
        return {
            "connections": list(self._connections),
            "total": len(self._connections),
        }


def _row(i):
    return {
        "id": 1000 + i,
        "remote_instance_id": f"peer-{i}",
        "remote_url": f"https://peer{i}.example",
        "status": "connected",
    }


def test_list_joins_serializes_each_connection_once(monkeypatch):
    rows = [_row(i) for i in range(3)]
    calls = []
    real = join_module._serialize_join

    def counting(conn):
        calls.append(conn["id"])
        return real(conn)

    monkeypatch.setattr(join_module, "_require_view", lambda *a, **k: None)
    monkeypatch.setattr(join_module, "_get_manager", lambda request: _Manager(rows))
    monkeypatch.setattr(join_module, "_serialize_join", counting)

    result = asyncio.run(
        join_module.list_joins(request=object(), status=None, current_user=object())
    )

    # One derivation per connection, not one per response key.
    assert calls == [row["id"] for row in rows]
    assert result["total"] == 3
    assert result["Joins"] == result["connections"]
    assert result["Joins"][0]["Join_id"] == "1000"
