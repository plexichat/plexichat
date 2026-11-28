"""PERF: PII scrub field set is derived once per export, not per row/key.

``scrub_third_party_pii`` previously re-checked every declared third-party
field name against ``legally_required`` for every mapping in the payload, and
``_scrub`` re-checked every mapping key against both field sets. Those sets are
fixed for a whole export, so the effective redaction set is derived once at
the entry point and threaded through the walk. These scalar tests pin that the
hoisted value is exactly the old predicate and that redacted output is byte
identical, including the legally-required opt-in and inline token scrubbing.

Run with::

    pytest -n 0 src/tests/dsar/test_perf_za271_pii_scrub_field_hoist.py -q
"""

from __future__ import annotations

import inspect
import json

import pytest

from src.core.dsar import privacy as privacy_mod
from src.core.dsar.privacy import THIRD_PARTY_PII_FIELDS, scrub_third_party_pii

pytestmark = [pytest.mark.unit]

PAYLOAD = {
    "user_id": 7,
    "relationships": [
        {"friend_username": "BobbyTables", "sender_email": "bob@example.test"},
        {"reporter_username": "ReporterX", "friend_email": "bob@example.test"},
    ],
    "messages": [{"content": "hey @BobbyTables cc bob@example.test from ReporterX"}],
}


def _legacy_scrub(value, fields, required, tokens, redacted):
    """The pre-hoist recursive walk, kept as an output oracle only."""
    if isinstance(value, dict):
        return {
            key: (
                redacted
                if key in fields and key not in required
                else _legacy_scrub(child, fields, required, tokens, redacted)
            )
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [_legacy_scrub(c, fields, required, tokens, redacted) for c in value]
    if isinstance(value, tuple):
        return tuple(
            _legacy_scrub(c, fields, required, tokens, redacted) for c in value
        )
    if isinstance(value, str):
        for token in tokens:
            if token in value:
                value = value.replace(token, redacted)
        return value
    return value


def _legacy(value, fields, legally_required, redacted, scrub_inline):
    """The pre-hoist public path, reproducing the per-mapping re-check."""
    required = frozenset(legally_required)
    found = set()
    if scrub_inline:
        for mapping in privacy_mod._iter_mappings(value):
            for field in fields:
                if field in required or field not in mapping:
                    continue
                candidate = mapping[field]
                if isinstance(candidate, str) and len(candidate) >= 3:
                    found.add(candidate)
    tokens = tuple(sorted(found, key=len, reverse=True))
    return _legacy_scrub(value, fields, required, tokens, redacted)


def test_scrub_field_set_is_derived_once_outside_the_walk():
    """The per-row/per-key membership re-checks are gone from the walk."""
    entry = inspect.getsource(privacy_mod.scrub_third_party_pii)
    collect = inspect.getsource(privacy_mod._collect_pii_values)
    walk = inspect.getsource(privacy_mod._scrub)

    assert "frozenset(fields) - required" in entry
    assert "scrub_fields" in entry
    assert "legally_required" not in collect
    assert "legally_required" not in walk
    assert len(inspect.signature(privacy_mod._collect_pii_values).parameters) == 2
    assert len(inspect.signature(privacy_mod._scrub).parameters) == 4


@pytest.mark.parametrize(
    "required,scrub_inline",
    [
        ((), True),
        (("friend_username",), True),
        (("friend_username", "sender_email", "reporter_username"), True),
        (THIRD_PARTY_PII_FIELDS, True),
        ((), False),
        (("sender_email",), False),
    ],
)
def test_hoisted_output_is_byte_identical_to_legacy(required, scrub_inline):
    """Hoisting the invariant field set never changes the redacted payload."""
    before = json.dumps(PAYLOAD, sort_keys=True)
    expected = _legacy(
        PAYLOAD, THIRD_PARTY_PII_FIELDS, required, "[redacted]", scrub_inline
    )
    actual = scrub_third_party_pii(
        PAYLOAD, legally_required=required, scrub_inline=scrub_inline
    )
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
    assert json.dumps(PAYLOAD, sort_keys=True) == before  # input unmutated


def test_legal_optin_and_inline_scrub_still_hold():
    """Scalar redaction outcomes are unchanged by the hoist."""
    default = scrub_third_party_pii(PAYLOAD)
    assert default["relationships"][0]["friend_username"] == "[redacted]"
    assert default["relationships"][0]["sender_email"] == "[redacted]"
    message = default["messages"][0]["content"]
    assert "BobbyTables" not in message
    assert "bob@example.test" not in message
    assert "ReporterX" not in message

    opted_in = scrub_third_party_pii(PAYLOAD, legally_required=["friend_username"])
    assert opted_in["relationships"][0]["friend_username"] == "BobbyTables"
    assert opted_in["relationships"][0]["sender_email"] == "[redacted]"
    assert "@BobbyTables" in opted_in["messages"][0]["content"]
    assert "bob@example.test" not in opted_in["messages"][0]["content"]
