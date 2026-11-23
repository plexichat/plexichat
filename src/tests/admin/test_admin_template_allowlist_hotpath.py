"""Guard: the admin-template name allowlist is hoisted, not rebuilt per call.

``load_admin_template`` runs on every admin UI page render. It used to rebuild
its template-name allowlist with ``frozenset({...})`` on *every* call, even
though the vocabulary is a pure invariant. Hoist it to module scope so the
per-request path only performs a membership check.

The allowlist is unchanged, so a name outside it still fails closed with
"Access Denied". A call-count test pins the absence of per-call ``frozenset()``
construction on this path.
"""

from __future__ import annotations

import builtins
from unittest.mock import patch

import pytest

from src.api.routes.admin import utils as admin_utils

pytestmark = pytest.mark.unit


def test_template_allowlist_is_a_module_level_frozenset():
    """The invariant allowlist lives at module scope, not inside the hot fn."""
    allowed = admin_utils._ADMIN_ALLOWED_TEMPLATES
    assert isinstance(allowed, frozenset)
    assert allowed == frozenset({"login.html", "dashboard.html", "migrations.html"})


def test_load_admin_template_does_not_rebuild_frozensets_per_call():
    """A rejected template name performs zero ``frozenset()`` constructions."""
    # Warm up imports / lazy state so they cannot pollute the count.
    assert (
        admin_utils.load_admin_template("../secrets.html") == "<h1>Access Denied</h1>"
    )

    real_frozenset = builtins.frozenset
    calls = []

    def counting_frozenset(iterable=(), /):
        calls.append(1)
        return real_frozenset(iterable)

    with patch("builtins.frozenset", counting_frozenset):
        results = [
            admin_utils.load_admin_template(name)
            for name in ("../secrets.html", "nope.html", 123)
        ]
    assert all(r == "<h1>Access Denied</h1>" for r in results)
    assert calls == [], (
        f"per-call frozenset() construction in hot path: {len(calls)} calls"
    )


def test_template_allowlist_still_fails_closed():
    """Hoisting must not widen the allowlist: a non-allowlisted name is refused."""
    assert admin_utils.load_admin_template("evil.html") == "<h1>Access Denied</h1>"
    assert admin_utils.load_admin_template("../config.yaml") == "<h1>Access Denied</h1>"
    assert admin_utils.load_admin_template(None) == "<h1>Access Denied</h1>"
