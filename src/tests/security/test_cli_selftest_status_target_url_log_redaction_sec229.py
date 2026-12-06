"""SEC-229: self-test remote status startup banner must not echo operator URL userinfo.

``--base-url`` is operator-supplied and may carry HTTP userinfo
(``https://svc:PASSWORD@statushost/probe``). ``handle_selftest`` printed the
value verbatim in the remote-status startup banner (``Status mode: probing
...``), writing the password to the startup output. The banner now routes the
target through the shared ``redact_url`` helper.

The canary uses a single-label host so no generic email/keyword sink pass can
mask the credential; it therefore fails before the fix (raw canary reaches the
printed banner) and passes after.
"""

import ast
import inspect
import uuid
from unittest.mock import patch

import pytest

import src.cli.selftest as cli_selftest

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_SEC229_STATUS_SECRET_" + uuid.uuid4().hex
BAD_URL = f"https://svc:{CANARY}@sec229host/probe"
SAFE_URL = "https://sec229host/probe"


def test_status_banner_redacts_operator_userinfo(capsys):
    with (
        patch("src.cli.status_probe.run_status_checks", return_value=[]),
        patch("src.cli.status_probe.summarize", return_value=True),
        pytest.raises(SystemExit),
    ):
        cli_selftest.handle_selftest(None, "127.0.0.1", 9, base_url=BAD_URL)

    out = capsys.readouterr().out
    assert "Status mode: probing" in out, out
    assert SAFE_URL in out, out
    assert CANARY not in out, "raw operator password leaked into status banner: " + out
    assert "svc:" not in out, "userinfo survived redaction: " + out


def test_status_banner_routes_through_redact_url():
    source = inspect.getsource(cli_selftest)
    assert (
        'print(f"Status mode: probing {base_url} (no local server)...")' not in source
    ), "raw operator base_url still interpolated into the status banner"
    assert "_log_safe_status_target(base_url)" in source, (
        "status banner must route through _log_safe_status_target (redact_url)"
    )
    tree = ast.parse(source)
    assert any(
        isinstance(n, ast.FunctionDef) and n.name == "_log_safe_status_target"
        for n in ast.walk(tree)
    ), "missing _log_safe_status_target helper"
