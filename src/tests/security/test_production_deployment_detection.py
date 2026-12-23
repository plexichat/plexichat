"""Production-only refusals must actually trigger on a production config.

``config.get`` is a plain dict lookup, so the old dotted key
``application.environment`` never resolved the nested YAML value. Every
caller therefore saw the ``development`` default and the production gates
(placeholder-secret abort, insecure key-source refusal) were unreachable.
"""

import pytest

import utils.config as shared_config

pytestmark = [pytest.mark.security, pytest.mark.unit]

PRODUCTION = {"application": {"environment": "production"}}


@pytest.fixture(autouse=True)
def _clear_pipeline_env(monkeypatch):
    for name in ("CI", "GITLAB_CI", "PLEXICHAT_SELF_TEST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("PLEXICHAT_ALLOW_INSECURE_SECRETS", raising=False)


def _patch_config(monkeypatch, document):
    """Mirror the real loader: only exact top-level keys resolve."""

    def get(key, default=None):
        return document.get(key, default)

    monkeypatch.setattr(shared_config, "get", get)


def test_nested_production_environment_is_detected(monkeypatch):
    from src.server import security_checks

    _patch_config(monkeypatch, PRODUCTION)
    monkeypatch.setattr(security_checks, "_in_container", lambda: False)

    assert security_checks.is_production_deployment() is True


def test_development_environment_is_not_production(monkeypatch):
    from src.server import security_checks

    _patch_config(monkeypatch, {"application": {"environment": "development"}})
    monkeypatch.setattr(security_checks, "_in_container", lambda: False)

    assert security_checks.is_production_deployment() is False


def test_bootstrap_utilities_detects_nested_production(monkeypatch):
    from src.bootstrap import utilities

    _patch_config(monkeypatch, PRODUCTION)
    monkeypatch.setattr(utilities, "_in_container", lambda: False)

    assert utilities._is_production_deployment() is True


def _insecure_document():
    return {
        "application": {"environment": "production"},
        "media": {"signing_key": "CHANGE_THIS_SIGNING_KEY"},
        "messaging": {"encrypt_messages": False},
        "selftest": {"enabled": False},
    }


def test_insecure_production_boot_is_refused(monkeypatch):
    from src.server import security_checks

    _patch_config(monkeypatch, _insecure_document())
    monkeypatch.setattr(security_checks, "is_production_deployment", lambda: True)

    with pytest.raises(ValueError, match="Production boot aborted"):
        security_checks._check_security_keys()


def test_insecure_production_boot_can_be_explicitly_overridden(monkeypatch):
    from src.server import security_checks

    _patch_config(monkeypatch, _insecure_document())
    monkeypatch.setattr(security_checks, "is_production_deployment", lambda: True)
    monkeypatch.setenv("PLEXICHAT_ALLOW_INSECURE_SECRETS", "true")

    security_checks._check_security_keys()
