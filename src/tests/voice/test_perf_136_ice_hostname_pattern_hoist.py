"""PERF-136: the relay hostname regex is compiled once, not per candidate."""

import re

from src.core.voice.signaling import ice
from src.core.voice.signaling.ice import ICECandidateValidator

_RELAY_HOSTNAME = (
    r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$"
)


def test_hostname_pattern_is_immutable_module_constant():
    pattern = ice._HOSTNAME_PATTERN
    assert isinstance(pattern, re.Pattern)
    assert pattern.pattern == _RELAY_HOSTNAME


def test_is_valid_hostname_never_recompiles(monkeypatch):
    validator = ICECandidateValidator()
    compiles = []
    real_compile = ice.re.compile

    def counting_compile(*args, **kwargs):
        compiles.append(1)
        return real_compile(*args, **kwargs)

    monkeypatch.setattr(ice.re, "compile", counting_compile)
    before = len(compiles)
    for _ in range(64):
        assert validator._is_valid_hostname("relay.example.com") is True
        assert validator._is_valid_hostname("turn-1.example.org") is True
        assert validator._is_valid_hostname("bad_host.example") is False
        assert validator._is_valid_hostname("a..b.example") is False
    assert len(compiles) - before == 0


def test_is_valid_hostname_behavior_unchanged():
    legacy = re.compile(_RELAY_HOSTNAME)
    validator = ICECandidateValidator()
    cases = (
        "localhost",
        "a-b.c-d.example",
        "1.2.3.4",
        "-bad.example",
        "bad-.example",
        "a..b",
        "a_b",
        "",
        "A.B",
    )
    for value in cases:
        assert validator._is_valid_hostname(value) is bool(legacy.match(value))
