"""SEC-213: self-test WebSocket gateway startup log must not echo operator URL userinfo.

``--base-url`` (and the remote-status base URL) is operator-supplied and may
carry HTTP userinfo. ``WebSocketTester.test_websocket`` derived a WebSocket
URL from it and interpolated the value verbatim into a startup INFO record
(``Testing WebSocket gateway: ...``), writing the password to the log sink.
SEC-196 redacted only the three ``Target:`` banners in ``runner.py``; this
sibling log site was left behind. It now routes through the shared
``redact_url`` helper.

The canary uses a single-label host so the generic sink's email/keyword
passes do not mask the credential; it therefore fails before the fix (raw
canary reaches the logged string) and passes after.
"""

import ast
import inspect
import uuid
from unittest.mock import patch

import pytest

import utils.logger as logger_mod
import src.core.selftest.services.websocket as ws_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_SEC213_WS_SECRET_" + uuid.uuid4().hex
BAD_URL = f"https://svc:{CANARY}@sec213ws/secure"
# ``base_url.replace("http", "ws") + "/gateway"``
BAD_WS_URL = "wss://svc:" + CANARY + "@sec213ws/secure/gateway"
SAFE_WS_URL = "wss://sec213ws/secure/gateway"


class _Ctx:
    base_url = BAD_URL
    token = "t"
    results = []


def _rendered(mock):
    return " ".join(
        str(part) for call in mock.call_args_list for part in (call.args, call.kwargs)
    )


def test_ws_gateway_log_redacts_operator_userinfo():
    with (
        patch.object(
            ws_mod.websocket, "create_connection", side_effect=RuntimeError("boom")
        ),
        patch.object(ws_mod.api, "get_internal_secret", return_value=None),
        patch.object(ws_mod.logger, "info") as log_info,
    ):
        ws_mod.WebSocketTester(_Ctx()).test_websocket()

    rendered = _rendered(log_info)
    assert "Testing WebSocket gateway:" in rendered, rendered
    assert SAFE_WS_URL in rendered, rendered
    assert CANARY not in rendered, "raw operator password leaked into log: " + rendered
    assert "svc:" not in rendered, "userinfo survived redaction: " + rendered
    # Defense in depth: the shared sink now masks URL userinfo as well, so
    # non-vacuity rests on the SAFE_WS_URL assertion above -- the sink leaves
    # a masked authority, never the canonical URL redact_url produces.
    assert CANARY not in logger_mod.sanitize_log_message(BAD_URL)


def test_ws_gateway_call_site_routes_through_redacting_helper():
    source = inspect.getsource(ws_mod)
    assert 'logger.info(f"Testing WebSocket gateway: {ws_url}")' not in source, (
        "raw operator ws_url still interpolated into a startup INFO log"
    )
    assert "_log_ws_gateway_target(ws_url)" in source, (
        "gateway banner must route through _log_ws_gateway_target (redact_url)"
    )
    tree = ast.parse(source)
    assert any(
        isinstance(n, ast.FunctionDef) and n.name == "_log_ws_gateway_target"
        for n in ast.walk(tree)
    ), "missing _log_ws_gateway_target helper"
