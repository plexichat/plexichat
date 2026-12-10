"""SEC-142: voice signaling startup logs must not echo operator URL userinfo.

``voice.mediasoup_url`` / ``voice.janus_url`` are operator config and can carry
HTTP userinfo (``wss://svc:PASSWORD@sfulhost``). ``initialize_modules`` used to
interpolate that value verbatim into its startup INFO record. The call site now
routes the URL through the shared ``redact_url`` helper.

The canary uses a single-label host so the generic log sink's keyword/email
passes do not mask the credential; the test is therefore non-vacuous and fails
before the fix (raw canary in the logged call) and passes after.
"""

import ast
import inspect
import uuid
from unittest.mock import patch

import pytest

import utils.logger as logger_mod
import src.server.initializer as init_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_SEC142_VOICE_SECRET_" + uuid.uuid4().hex
BAD_URL = f"wss://svc:{CANARY}@sec142host/room"
SAFE_URL = "wss://sec142host/room"


def _logged_text(mock):
    return " ".join(
        str(part) for call in mock.call_args_list for part in (call.args, call.kwargs)
    )


def test_voice_signaling_log_redacts_url_userinfo():
    """The startup log must carry only the redacted URL."""
    with patch.object(init_mod.logger, "info") as log_info:
        init_mod._log_voice_signaling_target("mediasoup-ws", BAD_URL)

    rendered = _logged_text(log_info)
    assert "Voice signaling initialized" in rendered, rendered
    assert SAFE_URL in rendered, rendered
    assert CANARY not in rendered, "raw operator password leaked into log: " + rendered
    assert "svc:" not in rendered, "userinfo survived redaction: " + rendered
    # Defense in depth: the shared sink now masks URL userinfo as well, so
    # non-vacuity rests on the SAFE_URL assertion above -- the sink leaves a
    # masked authority, never the canonical URL redact_url produces.
    assert CANARY not in logger_mod.sanitize_log_message(BAD_URL)


def test_initializer_call_site_is_redacted():
    """AST guard: initialize_modules must use the redacting log helper."""
    module_ast = ast.parse(inspect.getsource(init_mod))
    fn = next(
        node
        for node in ast.walk(module_ast)
        if isinstance(node, ast.FunctionDef) and node.name == "initialize_modules"
    )
    calls = [
        node
        for node in ast.walk(fn)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_log_voice_signaling_target"
    ]
    assert calls, (
        "initialize_modules must route the SFU URL through "
        "_log_voice_signaling_target (redact_url)"
    )
