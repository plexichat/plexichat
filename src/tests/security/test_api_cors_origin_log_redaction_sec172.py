"""SEC-172: API config startup logs must not echo operator CORS origin userinfo.

``api.cors_origins`` is operator-supplied and may carry HTTP userinfo
(``https://svc:PASSWORD@host``). ``_build_api_config`` interpolated the raw
origins into two startup DEBUG records, writing the credential to the log
sink. Both sites now route the origins through the shared ``redact_url``
helper.

The canary uses a single-label host so the generic log sink's keyword/email
passes do not mask the credential: this test is non-vacuous, fails on the
unfixed tree and passes after the fix.
"""

import ast
import inspect
import uuid
from unittest.mock import patch

import pytest

import utils.logger as logger_mod
import src.api.config as api_config_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_SEC172_CORS_SECRET_" + uuid.uuid4().hex
BAD_ORIGIN = f"https://svc:{CANARY}@sec172host"
SAFE_ORIGIN = "https://sec172host"


def _rendered(mock):
    return " ".join(
        str(part) for call in mock.call_args_list for part in (call.args, call.kwargs)
    )


def _capture(cfg_get):
    with (
        patch.object(api_config_mod.config, "get", side_effect=cfg_get),
        patch.object(logger_mod, "debug") as dbg,
    ):
        api_config_mod.clear_api_config_cache()
        api_config_mod._build_api_config()
    return _rendered(dbg)


def test_api_config_cors_origin_log_redacts_userinfo():
    def cfg_get(key, default=None):
        if key == "api":
            return {"cors_origins": [BAD_ORIGIN]}
        return default

    rendered = _capture(cfg_get)
    assert "Raw api_conf" in rendered, rendered
    assert "cors_origins from conf" in rendered, rendered
    assert CANARY not in rendered, (
        "raw operator CORS credential leaked into log: " + rendered
    )
    assert SAFE_ORIGIN in rendered, rendered
    assert "svc:" not in rendered, "userinfo survived redaction: " + rendered
    # Defense in depth: the shared sink now masks URL userinfo as well, so
    # non-vacuity rests on the SAFE_ORIGIN assertion above -- the sink leaves
    # a masked authority, never the canonical origin redact_url produces.
    assert CANARY not in logger_mod.sanitize_log_message(BAD_ORIGIN)


def test_build_api_config_call_site_is_redacted():
    module_ast = ast.parse(inspect.getsource(api_config_mod))
    fn = next(
        node
        for node in ast.walk(module_ast)
        if isinstance(node, ast.FunctionDef) and node.name == "_build_api_config"
    )
    names = {node.id for node in ast.walk(fn) if isinstance(node, ast.Name)}
    assert {"_log_safe_api_conf", "_log_safe_cors_origins"}.issubset(names), (
        "startup CORS origin logs must route through redact_url helpers: " + str(names)
    )
