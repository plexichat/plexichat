"""PERF: importing passkeys must not import the optional ``webauthn`` library.

``src/core/auth/passkeys.py`` is imported by the auth package on every process
start (the API app, the CLI and the managers all reach it), but the WebAuthn
library is only needed when a passkey ceremony actually runs. Importing it
eagerly drags in cryptography/OpenSSL, cbor2, pyasn1 and friends -- hundreds of
milliseconds of cold-start work for a feature most requests never touch. The
module now probes for the package with ``find_spec`` and loads the symbols on
first use.

A child interpreter is required for the isolation assertion: the pytest
process has already imported ``webauthn`` through other passkey tests, so its
``sys.modules`` cannot prove what a bare ``import src.core.auth.passkeys``
does.
"""

import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.unit

_CHILD = """
import sys
sys.path[:0] = [{root!r}, {src!r}]
import src.core.auth.passkeys as passkeys
assert "webauthn" not in sys.modules, "importing passkeys pulled in webauthn"
if passkeys.WEBAUTHN_AVAILABLE:
    passkeys._ensure_webauthn_symbols()
    assert "webauthn" in sys.modules, "first ceremony use must import webauthn"
    assert passkeys.generate_registration_options is not None
    assert passkeys.PublicKeyCredentialDescriptor is not None
print("PASSKEYS_WEBAUTHN_LAZY")
"""


def test_importing_passkeys_does_not_import_webauthn():
    """``import src.core.auth.passkeys`` stays free of the webauthn library."""
    code = _CHILD.format(root=str(PROJECT_ROOT), src=str(PROJECT_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    assert "PASSKEYS_WEBAUTHN_LAZY" in result.stdout


def test_first_use_import_keeps_patched_symbols(monkeypatch):
    """The one-shot loader fills placeholders only; patched fakes survive.

    Many passkey tests replace ``src.core.auth.passkeys.<symbol>`` with a fake
    and flip ``WEBAUTHN_AVAILABLE`` on. The lazy loader must not overwrite
    those fakes when it runs.
    """
    from src.core.auth import passkeys

    sentinel = object()
    monkeypatch.setattr(passkeys, "verify_registration_response", sentinel)
    monkeypatch.setattr(passkeys, "_webauthn_symbols_loaded", False)

    passkeys._ensure_webauthn_symbols()

    assert passkeys.verify_registration_response is sentinel
