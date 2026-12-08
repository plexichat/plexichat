"""Secret-bearing config files must be private, not umask-derived.

The config document holds resolved credentials (database/cache/S3 passwords,
generated media signing keys, webhook secrets) once environment interpolation
and ``secretref:`` resolution have run. The loader historically created the file
with the process umask (0644 under the common 022) and preserved whatever mode
an older install had, so every local user could read the deployment's secrets.
The docs already tell operators to keep the file at 0600; these tests pin that
the loader enforces it for secret-bearing documents while leaving the mode of a
non-secret config alone (shared deployments may rely on group read).
"""

import os
import stat

import pytest

from src.utils.common_utils.utils.config.core import ConfigLoader

pytestmark = [pytest.mark.security, pytest.mark.unit]

DEFAULTS = {
    "database": {"postgres": {"host": "db", "password": "${PX_TEST_DB_PASSWORD}"}},
    "media": {"signing_key": ""},
}


def _write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_new_secret_config_is_private_under_permissive_umask(tmp_path, monkeypatch):
    """A fresh config carrying credentials is never created 0644."""
    monkeypatch.setenv("PX_TEST_DB_PASSWORD", "hunter2-hunter2-hunter2")
    path = tmp_path / "config.yaml"

    old_umask = os.umask(0o022)
    try:
        ConfigLoader(str(path), default_config=DEFAULTS)
    finally:
        os.umask(old_umask)

    assert _mode(path) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_existing_world_readable_secret_config_is_tightened_on_load(tmp_path):
    """A legacy 0644 config holding a secret is locked down when loaded."""
    path = tmp_path / "config.yaml"
    _write(
        path,
        "database:\n  postgres:\n    password: legacy-secret-value\n",
    )
    os.chmod(path, 0o644)

    ConfigLoader(str(path), default_config=DEFAULTS)

    assert _mode(path) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o664])
def test_saving_a_secret_tightens_a_permissive_config(tmp_path, mode):
    """Persisting generated key material never keeps a group/world-readable mode."""
    path = tmp_path / "config.yaml"
    _write(path, "a: 1\n")
    os.chmod(path, mode)
    loader = ConfigLoader(str(path), default_config={"a": 1})

    loader.set("media", {"signing_key": "f" * 64})

    assert _mode(path) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_private_secret_config_stays_private(tmp_path):
    """An already-0600 secret config is left at 0600 through load and save."""
    path = tmp_path / "config.yaml"
    _write(path, "database:\n  postgres:\n    password: already-private\n")
    os.chmod(path, 0o600)

    loader = ConfigLoader(str(path), default_config=DEFAULTS)
    loader.set("database", {"postgres": {"password": "rotated-private"}})

    assert _mode(path) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_non_secret_config_mode_is_preserved(tmp_path):
    """Non-secret configs keep the documented mode-preservation behaviour."""
    path = tmp_path / "config.yaml"
    _write(path, "a: 1\n")
    os.chmod(path, 0o644)
    loader = ConfigLoader(str(path), default_config={"a": 1})

    loader.set("a", 2)

    assert _mode(path) == 0o644


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_non_secret_suffix_keys_do_not_trigger_tightening(tmp_path):
    """Secret-ish stems with a non-secret suffix (ttl/path) are not credentials."""
    path = tmp_path / "config.yaml"
    _write(
        path,
        "ratelimit:\n  token_ttl: 60\n  api_key_path: /run/keys/api\n",
    )
    os.chmod(path, 0o644)

    ConfigLoader(str(path), default_config={})

    assert _mode(path) == 0o644
