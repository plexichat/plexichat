"""Regression: external-link host extraction must not re-sub a constant regex.

``ExternalLinkRule._extract_host`` runs once per whitespace-delimited token of
every message automod scans. It used to call ``re.sub`` with a literal
"collapse the slash run after a scheme" pattern on each token. ``re``'s
module-level cache makes that a dict lookup on every call, and the pattern is
static, so it belongs in a module-level precomputed constant.

The test counts ``re.sub`` calls with that exact source string, which is
deterministic (unlike a wall-clock threshold) and fails on the unfixed code.
"""

import re

from src.core.automod.models import Rule, RuleType
from src.core.automod.rules import links

_SCHEME_SLASH_SRC = r"^([a-zA-Z][a-zA-Z0-9+.\-]*:)/+"


def _rule():
    return Rule(
        id=1,
        server_id=1,
        name="link rule",
        rule_type=RuleType.EXTERNAL_LINKS,
        enabled=True,
        config={"mode": "blacklist", "blacklist": []},
        actions=[],
        applied_roles=[],
        exempt_roles=[],
        exempt_channels=[],
        priority=1,
        created_at=0,
        updated_at=0,
        created_by=1,
    )


def test_extract_host_does_not_re_sub_scheme_slash_regex(monkeypatch):
    rule = links.ExternalLinkRule(_rule())

    real_sub = re.sub
    subs = []

    def counting_sub(pattern, *args, **kwargs):
        if isinstance(pattern, str) and pattern == _SCHEME_SLASH_SRC:
            subs.append(pattern)
        return real_sub(pattern, *args, **kwargs)

    monkeypatch.setattr(links.re, "sub", counting_sub)

    # Tokens that reach the scheme-slash normalization on the hot path, plus a
    # plain domain that never has a scheme. Repeat to make per-call re-sub
    # obvious.
    tokens = [
        "https:///evil.example/x",
        "https:////evil.example/x",
        r"https:\evil.example\x",
        "https://evil.example/x",
        "http:/evil.example/a",
        "ftp:////evil.example/a",
        "evil.example",
    ]
    for _ in range(50):
        for token in tokens:
            rule._extract_host(token)

    assert subs == [], (
        f"scheme-slash regex re-subbed {len(subs)} times in _extract_host; "
        "it must be a module-level precomputed constant"
    )


def test_extract_host_behavior_preserved():
    rule = links.ExternalLinkRule(_rule())

    # A run of slashes after the scheme is collapsed to // before authority
    # parsing, so all of these resolve to the same host.
    assert rule._extract_host("https:///evil.example/x") == "evil.example"
    assert rule._extract_host("https:////evil.example/x") == "evil.example"
    assert rule._extract_host("http:/evil.example/a") == "evil.example"
    assert rule._extract_host(r"https:\evil.example\x") == "evil.example"
    assert rule._extract_host("https://evil.example/x") == "evil.example"
    assert rule._extract_host("evil.example") == "evil.example"

    # The precomputed constant exists with the exact pattern text.
    assert isinstance(links._SCHEME_SLASH_RUN_RE, re.Pattern)
    assert links._SCHEME_SLASH_RUN_RE.pattern == _SCHEME_SLASH_SRC
