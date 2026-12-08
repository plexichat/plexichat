"""SEC-196: self-test startup target logs must not echo operator URL userinfo.

``--base-url`` / the remote-status base URL is operator-supplied and may carry
HTTP userinfo. ``SelfTestRunner`` used to interpolate it verbatim into three
startup INFO records (``Target: ...``), writing the password to the log sink.
Those call sites now route through the shared ``redact_url`` helper.

The canary uses a single-label host so the generic sink's email/keyword passes
do not mask the credential; it therefore fails before the fix (raw canary
reaches the logged string) and passes after.
"""

import ast
import inspect
import uuid
from unittest.mock import patch

import pytest

import utils.logger as logger_mod
import src.core.selftest.runner as runner_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_SEC196_TARGET_SECRET_" + uuid.uuid4().hex
BAD_URL = f"https://svc:{CANARY}@sec196host/secure"
SAFE_URL = "https://sec196host/secure"


def _logged_text(mock):
    return " ".join(
        str(part) for call in mock.call_args_list for part in (call.args, call.kwargs)
    )


def test_selftest_target_log_redacts_url_userinfo():
    with patch.object(runner_mod.logger, "info") as log_info:
        runner_mod._log_selftest_target(BAD_URL)

    rendered = _logged_text(log_info)
    assert "Target:" in rendered, rendered
    assert SAFE_URL in rendered, rendered
    assert CANARY not in rendered, "raw operator password leaked into log: " + rendered
    assert "svc:" not in rendered, "userinfo survived redaction: " + rendered
    # Defense in depth: the shared sink now masks URL userinfo as well, so
    # non-vacuity rests on the SAFE_URL assertion above -- the sink leaves a
    # masked authority, never the canonical URL redact_url produces.
    assert CANARY not in logger_mod.sanitize_log_message(BAD_URL)


def test_runner_target_call_sites_use_redacting_helper():
    source = inspect.getsource(runner_mod)
    assert 'logger.info(f"Target: {self.ctx.base_url}")' not in source, (
        "raw operator base_url still interpolated into a startup INFO log"
    )
    assert source.count("_log_selftest_target(self.ctx.base_url)") >= 3, (
        "every Target: banner must route through _log_selftest_target (redact_url)"
    )
    tree = ast.parse(source)
    assert any(
        isinstance(n, ast.FunctionDef) and n.name == "_log_selftest_target"
        for n in ast.walk(tree)
    ), "missing _log_selftest_target helper"
