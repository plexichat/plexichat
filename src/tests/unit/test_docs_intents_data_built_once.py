"""Gateway intents docs data is derived from static enum data only once.

``get_gateway_intents_docs_data`` rebuilt an identical row list on every docs
render, re-scanning the GatewayIntent enum and re-resolving every static
description. The scalar checks below pin the one-time build while keeping the
rendered data shape identical.
"""

from src.api.routes.docs import dynamic
import src.api.websocket.intents as intents


def test_gateway_intents_docs_data_built_once(monkeypatch):
    monkeypatch.setattr(dynamic, "_gateway_intents_docs_cache", None)
    calls = []
    real = intents.get_intent_description

    def counting(intent):
        calls.append(intent)
        return real(intent)

    monkeypatch.setattr(intents, "get_intent_description", counting)

    first = dynamic.get_gateway_intents_docs_data()
    second = dynamic.get_gateway_intents_docs_data()

    assert first == second
    assert len(first["rows"]) > 0
    # One description lookup per intent across repeated calls, not one per call.
    assert len(calls) == len(first["rows"])


def test_gateway_intents_docs_shape_unchanged(monkeypatch):
    monkeypatch.setattr(dynamic, "_gateway_intents_docs_cache", None)
    from src.api.websocket.intents import (
        ALL_INTENTS,
        DEFAULT_INTENTS,
        PRIVILEGED_INTENTS,
        get_intent_description,
    )
    from src.core.events.types import GatewayIntent

    data = dynamic.get_gateway_intents_docs_data()

    assert data["default_value"] == int(DEFAULT_INTENTS)
    assert data["all_value"] == int(ALL_INTENTS)
    assert data["privileged_value"] == int(PRIVILEGED_INTENTS)
    assert len(data["rows"]) == len(list(GatewayIntent))
    for row in data["rows"]:
        assert row["description"] == get_intent_description(GatewayIntent(row["value"]))
