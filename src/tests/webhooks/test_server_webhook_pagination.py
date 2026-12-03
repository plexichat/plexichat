"""Bounded pagination on GET /{server_id}/webhooks."""

import inspect

import pytest
from fastapi.params import Query as QueryParam

from src.api.routes.servers.webhooks import (
    MAX_SERVER_WEBHOOKS_OFFSET,
    MAX_SERVER_WEBHOOKS_PAGE,
    get_server_webhooks,
)
from src.core.security.hardening import HardeningViolation
from src.core.webhooks.manager.crud import WebhookCRUDMixin


class TestRouteBounds:
    def test_query_parameters_declared(self):
        params = inspect.signature(get_server_webhooks).parameters
        for name, default in (("limit", 50), ("offset", 0)):
            query = params[name].default
            assert isinstance(query, QueryParam)
            assert query.default == default
            kinds = [type(m).__name__ for m in query.metadata]
            assert "Ge" in kinds and "Le" in kinds
        limit_meta = params["limit"].default.metadata
        offset_meta = params["offset"].default.metadata
        assert next(m.ge for m in limit_meta if type(m).__name__ == "Ge") == 1
        assert (
            next(m.le for m in limit_meta if type(m).__name__ == "Le")
            == MAX_SERVER_WEBHOOKS_PAGE
        )
        assert next(m.ge for m in offset_meta if type(m).__name__ == "Ge") == 0
        assert (
            next(m.le for m in offset_meta if type(m).__name__ == "Le")
            == MAX_SERVER_WEBHOOKS_OFFSET
        )
        assert MAX_SERVER_WEBHOOKS_PAGE == 100
        assert MAX_SERVER_WEBHOOKS_OFFSET >= MAX_SERVER_WEBHOOKS_PAGE
        assert "limit=limit, offset=offset" in inspect.getsource(get_server_webhooks)


class TestManagerPagination:
    def _seed(self, setup, count):
        for i in range(count):
            setup["webhooks"].create_webhook(
                user_id=setup["owner"].id,
                channel_id=setup["channel"].id,
                name=f"Paged Webhook {i}",
            )

    def test_no_limit_path_preserves_full_read(self, fresh_server):
        self._seed(fresh_server, 2)
        rows = fresh_server["webhooks"].get_server_webhooks(
            fresh_server["owner"].id, fresh_server["server"].id
        )
        assert len(rows) == 2

    def test_limit_and_offset(self, fresh_server):
        self._seed(fresh_server, 3)
        mgr = fresh_server["webhooks"]
        uid, sid = fresh_server["owner"].id, fresh_server["server"].id
        first = mgr.get_server_webhooks(uid, sid, limit=1)
        second = mgr.get_server_webhooks(uid, sid, limit=1, offset=1)
        assert len(first) == 1
        assert len(second) == 1
        assert first[0].id != second[0].id

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"limit": 0},
            {"limit": -1},
            {"limit": MAX_SERVER_WEBHOOKS_PAGE + 1},
            {"offset": -1},
            {"offset": MAX_SERVER_WEBHOOKS_OFFSET + 1},
        ],
    )
    def test_rejects_out_of_bounds(self, fresh_server, kwargs):
        with pytest.raises(HardeningViolation):
            fresh_server["webhooks"].get_server_webhooks(
                fresh_server["owner"].id, fresh_server["server"].id, **kwargs
            )

    def test_facade_forwards_pagination(self, monkeypatch):
        import src.core.webhooks as webhooks

        captured = {}

        class Stub:
            def get_server_webhooks(self, user_id, server_id, **kwargs):
                captured.update(kwargs)
                return []

        monkeypatch.setattr(webhooks, "_get_manager", lambda: Stub())
        webhooks.get_server_webhooks(1, 2, limit=7, offset=3)
        assert captured == {"limit": 7, "offset": 3}

    def test_source_uses_bounded_limit_offset(self):
        source = inspect.getsource(WebhookCRUDMixin.get_server_webhooks)
        assert "LIMIT ? OFFSET ?" in source
        assert "bounded_int" in source
        assert "limit is not None" in source
