"""Regression: token-verify buckets key on a canonical IP, not raw XFF.

Both verify_token mirrors used to interpolate the client address verbatim into
``token_verify:{ip}``. A caller behind a trusted proxy controls the XFF spelling
and could rotate IPv6 case / zero compression, IPv4-mapped aliases and
whitespace to obtain an unlimited verification budget from one host.
"""

import ast
import subprocess
from pathlib import Path

from src.core.auth.rate_limit_ip_principal import canonical_rate_limit_ip

ROOT = Path(__file__).resolve().parents[3]
MIRRORS = (
    "src/core/auth/managers/session/verification.py",
    "src/core/auth/managers/session/lifecycle.py",
)

# (canonical principal, equivalent caller-controlled spellings)
_SPELLINGS = (
    (
        "2001:db8::1",
        (
            "2001:db8::1",
            "2001:0DB8:0000:0000:0000:0000:0000:0001",
            "  2001:db8::1  ",
        ),
    ),
    (
        "192.0.2.10",
        (
            "192.0.2.10",
            "::ffff:192.0.2.10",
            " 192.0.2.10 ",
        ),
    ),
    (
        "fe80::1",
        (
            "fe80::1",
            "FE80::1",
            "fe80::1%eth0",
        ),
    ),
)


def test_ip_spellings_share_one_token_verify_bucket_key():
    for canonical, spellings in _SPELLINGS:
        keys = {f"token_verify:{canonical_rate_limit_ip(ip)}" for ip in spellings}
        assert keys == {f"token_verify:{canonical}"}, (canonical, spellings, keys)


def test_missing_or_blank_ip_uses_one_shared_bucket():
    keys = {canonical_rate_limit_ip(value) for value in (None, "", "   ")}
    assert keys == {"unknown"}


def test_both_verify_mirrors_canonicalize_the_rate_limit_key():
    """Guard both MRO mirrors from drifting back to the raw address."""
    for rel in MIRRORS:
        src = subprocess.check_output(
            ["git", "show", f"HEAD:{rel}"], cwd=ROOT, text=True
        )
        tree = ast.parse(src)
        fn = next(
            n
            for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name == "verify_token"
        )
        body = ast.get_source_segment(src, fn) or ""
        assert 'f"token_verify:{canonical_rate_limit_ip(ip_address)}"' in body, rel
