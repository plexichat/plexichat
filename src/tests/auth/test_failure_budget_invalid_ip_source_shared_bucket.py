"""Rotating a malformed source must not mint a fresh login failure budget.

Final IP/principal key-authority sweep. The rate-limit principal helper
``normalise_ip_address`` now folds every unparseable source onto one shared
``INVALID_IP_PRINCIPAL`` bucket, and the invite / download-ticket guess keys
re-validate their canonical IP for the same reason. The parallel canonicalizer
in the LOGIN failure budget, ``login._canonical_source_ip``, still returned
unparseable text verbatim. Every row in ``auth_failed_logins`` is keyed by a
blind index of that value, so a caller-influenced malformed source selected its
own per-(user, IP) and global credential-stuffing bucket: alternating garbage
strings gave the attacker a fresh budget per guess and no 429, exactly the gap
the rate-limit-side folds already closed.

The fix folds every non-IP onto the shared ``INVALID_IP_PRINCIPAL`` principal.
The behavioural test drives the real ``login`` path and is non-vacuous: on the
unfixed tree the fourth attempt (correct password, another malformed source)
succeeds instead of being refused.

Run with::

    pytest src/tests/auth/test_failure_budget_invalid_ip_source_shared_bucket.py -q -n 0
"""

from __future__ import annotations

import ipaddress
import subprocess
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core.ratelimit.manager.constants import MAX_COMPONENT_KEY_LENGTH
from src.core.ratelimit.manager.principals import INVALID_IP_PRINCIPAL
from src.core.auth.exceptions import InvalidCredentialsError
from src.core.auth.managers.session.login import _canonical_source_ip
from src.utils import encryption

pytestmark = [pytest.mark.auth, pytest.mark.security]

MALFORMED_SOURCES = (
    "attacker-chosen-source-A",
    "attacker-chosen-source-B",
    "attacker-chosen-source-C",
    "attacker-chosen-source-D",
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_LOGIN_REL = "src/core/auth/managers/session/login.py"

# Committed-tree pin: the fold must survive in HEAD, not just the working tree.
_FOLD_MARKER = (
    "        from src.core.ratelimit.manager.principals import INVALID_IP_PRINCIPAL\n"
    "\n"
    "        return INVALID_IP_PRINCIPAL\n"
)


def _register(auth_manager):
    username = f"invalidsrc_{uuid.uuid4().hex[:10]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    return username


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _committed(commit: str, path: str) -> str:
    proc = _git("show", f"{commit}:{path}")
    assert proc.returncode == 0, f"{path!r} missing from commit: {proc.stderr.strip()}"
    return proc.stdout


def test_premise_sources_are_genuinely_unparseable_and_rotatable() -> None:
    """Premise guard: no assertion can pass on a parseable-IP technicality."""
    for source in MALFORMED_SOURCES:
        with pytest.raises(ValueError):
            ipaddress.ip_address(source)
        assert source.strip() == source
        assert 0 < len(source) <= MAX_COMPONENT_KEY_LENGTH
    assert len(set(MALFORMED_SOURCES)) == len(MALFORMED_SOURCES)


def test_malformed_sources_fold_to_one_shared_failure_principal() -> None:
    for source in MALFORMED_SOURCES:
        assert _canonical_source_ip(source) == INVALID_IP_PRINCIPAL


def test_malformed_rotation_cannot_evade_global_credential_stuffing_budget(
    db, auth_manager, monkeypatch
) -> None:
    """End to end: alternating malformed sources share ONE failure budget.

    Unfixed: four distinct malformed sources each get their own ip_index, so
    three wrong guesses fill three separate buckets and the fourth request
    with the CORRECT password succeeds. Fixed: all four fold onto the shared
    invalid-ip principal, so the fourth is refused like any throttled guess.
    """
    manager = auth_manager._get_manager()
    monkeypatch.setitem(manager._config["security"], "credential_stuffing_ip_limit", 3)
    username = _register(auth_manager)

    with patch.object(encryption, "verify_password", return_value=False):
        for source in MALFORMED_SOURCES[:3]:
            with pytest.raises(InvalidCredentialsError):
                auth_manager.login(username, "WrongPassword123!", ip_address=source)

    # All three guesses must have charged a single shared sentinel row.
    rows = db.fetch_all("SELECT attempts FROM auth_failed_logins WHERE user_id = -1")
    assert len(rows) == 1, f"malformed sources minted {len(rows)} failure buckets"
    assert rows[0]["attempts"] >= 3

    # A correct password from yet another malformed source is still refused.
    with (
        patch.object(encryption, "verify_password", return_value=True),
        pytest.raises(InvalidCredentialsError),
    ):
        auth_manager.login(username, "TestPass123!", ip_address=MALFORMED_SOURCES[3])


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def test_fold_marker_present_in_committed_tree(commit_sha: str) -> None:
    assert _FOLD_MARKER in _committed(commit_sha, _LOGIN_REL)


def test_fold_marker_pin_is_non_vacuous() -> None:
    reverted = "    except ValueError:\n        return text\n"
    assert _FOLD_MARKER not in reverted
