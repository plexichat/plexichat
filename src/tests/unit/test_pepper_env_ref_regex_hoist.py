"""Regression: pepper env-reference regex is compiled once, not per call.

PERF-ZA272: ``_expand_env_ref`` used to call ``re.compile`` (and a local
``import re``) on every invocation. The pattern is constant and sits on the
resolve_secret/resolve_pin paths, so it is now a module-level compiled object.
These assertions are scalar/attribute only and check both the hoist and the
byte-for-byte invariance of the expansion output.
"""

import inspect

import pytest

from src.utils.encryption import pepper


_EXPECTED_PATTERN = r"\$\{([^}:]+)(?::-(.*?))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"


@pytest.mark.unit
def test_env_ref_regex_is_module_level():
    pattern = pepper._ENV_REF_RE
    assert hasattr(pattern, "sub")
    assert pattern.pattern == _EXPECTED_PATTERN


@pytest.mark.unit
def test_expand_env_ref_has_no_per_call_compile():
    src = inspect.getsource(pepper._expand_env_ref)
    assert "compile" not in src
    assert "import re" not in src
    assert "_ENV_REF_RE.sub" in src


@pytest.mark.unit
def test_expand_env_ref_uses_hoisted_pattern(monkeypatch):
    monkeypatch.setenv("ZA272_SECRET_REF", "s3cr3t")
    seen = []
    real_sub = pepper._ENV_REF_RE.sub

    class Spy:
        pattern = _EXPECTED_PATTERN

        def sub(self, repl, string, *args, **kwargs):
            seen.append(string)
            return real_sub(repl, string, *args, **kwargs)

    monkeypatch.setattr(pepper, "_ENV_REF_RE", Spy())
    assert pepper.resolve_secret("${ZA272_SECRET_REF}") == "s3cr3t"
    assert seen == ["${ZA272_SECRET_REF}"]


@pytest.mark.unit
def test_env_ref_expansion_output_invariant(monkeypatch):
    monkeypatch.setenv("ZA272_A", "alpha")
    monkeypatch.setenv("ZA272_B", "beta")
    cases = {
        "${ZA272_A}": "alpha",
        "$ZA272_B": "beta",
        "${ZA272_MISSING:-fallback}": "fallback",
        "no-refs": "no-refs",
        "${ZA272_A}/$ZA272_B": "alpha/beta",
        "trailing-$": "trailing-$",
    }
    for raw, expected in cases.items():
        assert pepper.resolve_secret(raw) == expected
        assert pepper._expand_env_ref(raw) == expected
