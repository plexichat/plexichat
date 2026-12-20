"""Regression: the fused Valkey quota script must load the shared bucket's
high-water clock *before* deriving hourly/daily quota deadlines from it.

The commit that made quota deadlines monotonic inserted
``local quota_now = math.max(now, last_update)`` at the top of
``_TOKEN_BUCKET_WITH_SECONDARY_LUA`` -- above the later
``local last_update = now`` declaration. In Lua a local is not in scope before
its declaration, so that expression reads a nil global and ``math.max`` raises:
every token-bucket check carrying hourly/daily limits failed closed on a real
Valkey server, while the in-process backend kept working. The other tests model
the script in Python and never execute Lua, so they could not catch this.
"""

import pytest

import src.core.ratelimit.storage.valkey as valkey_module

pytestmark = [pytest.mark.unit, pytest.mark.ratelimit]

_SCRIPT = valkey_module._TOKEN_BUCKET_WITH_SECONDARY_LUA
_DECL = "local last_update = now"
_FROM_STATE = "last_update = tonumber(state.last_update)"
_QUOTA = "local quota_now = math.max(now, math.min(last_update, now + skew))"


def test_quota_clock_is_derived_after_high_water_is_loaded() -> None:
    """The Lua script must declare, hydrate, then use the high-water clock."""
    assert _DECL in _SCRIPT
    assert _FROM_STATE in _SCRIPT
    assert _QUOTA in _SCRIPT

    decl_at = _SCRIPT.index(_DECL)
    from_state_at = _SCRIPT.index(_FROM_STATE)
    quota_at = _SCRIPT.index(_QUOTA)

    assert decl_at < from_state_at < quota_at, (
        "quota_now must be computed after last_update is hydrated from the "
        f"shared bucket (decl={decl_at}, from_state={from_state_at}, "
        f"quota={quota_at})"
    )
