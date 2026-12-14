"""
Rate limiting helpers.

Provides check_rate_limit and reset_rate_limit functions
with Valkey primary and in-memory fallback.
"""

import os
import threading
import time
from collections import OrderedDict
from typing import List, Tuple

import utils.logger as logger
from src.core.security.hardening import bounded_int
from ..valkey_client import (
    get_client,
    is_available,
    ValkeyOperationError,
)
from .operations import cache_delete, invalidate_pattern

# Global map for in-memory rate limiting when Valkey is unavailable. It is an
# OrderedDict so a hard entry cap can evict the least-recently-used key: the
# previous age-only sweep never removed anything while all counters were fresh,
# letting a flood of distinct keys grow the map without bound (memory DoS).
_mem_rate_limits: "OrderedDict[str, List[float]]" = OrderedDict()
_MEM_RATE_LIMIT_MAX_KEYS = 5000
_mem_rate_limits_lock = threading.Lock()

# Atomic INCR + first-hit EXPIRE. Doing this in Lua closes the race where a
# process died (or EXPIRE failed) between INCR and EXPIRE: previously the
# counter then persisted with NO TTL and the user/IP was rate-limited
# permanently.
_INCR_EXPIRE_SCRIPT = """
local current = redis.call("INCR", KEYS[1])
if current == 1 then
    redis.call("EXPIRE", KEYS[1], ARGV[1])
end
return current
"""


# Key namespaces that back security-critical (bearer-credential) budgets. A
# limiter backend fault must deny for these even when an operator enabled the
# global ``rate_limiting.fail_open_on_backend_error`` escape hatch for ordinary
# product limiters. Without this, that single config line would silently reopen
# online brute force of invite codes with no code change to the invite route.
#
# Admin 2FA is the same class of guard. ``_check_otp_attempt_limit`` charges
# ``admin_otp:<challenge fingerprint>``, the account-wide budget uses
# ``admin_otp_account:<admin id>``, and the disable flow uses
# ``disable:<admin id>`` (a future rename should keep the ``admin_otp`` family).
# Failing open here would lift the only bound on admin TOTP/backup-code
# guessing during a Valkey fault, and falling back to a per-process dict when
# the store is wholly unavailable would multiply that budget by worker count.
_FAIL_CLOSED_KEY_PREFIXES = (
    "invites:redeem-guess:",
    "admin_otp:",
    "admin_otp_account:",
    "admin_otp_disable:",
    "disable:",
)
# Stash share-link tokens are bearer credentials with an OPTIONAL password: a
# guessed token plus unlimited password guesses turns a faulted limiter + the
# global fail-open override into a content-disclosure primitive. The per-link
# guess budget (``stash:share-link-verify:``) is therefore unconditional
# fail-closed, exactly like the invite-code guess budget above.
_FAIL_CLOSED_KEY_PREFIXES += ("stash:share-link-verify:",)
# Stash download tickets are bearer credentials too: whoever holds one can
# fetch the item's bytes, and redeeming it is the credential-check half. The
# redeem route charges its per-source and instance-wide guess budgets under
# this namespace (and even documents that check_rate_limit fails closed on a
# fault). If it inherited the global fail-open override, a Valkey fault plus
# that config line would allow unlimited online guessing of ticket codes --
# a content-disclosure primitive. Keep the whole family fail-closed.
_FAIL_CLOSED_KEY_PREFIXES += ("stash:download-ticket-redeem-guess:",)

# The account-scoped admin PASSWORD guessing budget is the guard that survives
# an attacker rotating source IPs (the per-IP ``admin_login:`` bucket is fresh
# for each address). ``_check_admin_password_budget`` documents that limiter
# faults deny, but a Valkey fault does not raise through ``check_rate_limit``
# for an unregistered namespace -- it inherits the global
# ``fail_open_on_backend_error`` override and hands back an allowance. One
# config line plus a limiter outage would otherwise lift the only bound on
# online admin password guessing, and the admin login route has no per-route
# ``@rate_limit`` to fall back on. Keep it fail-closed like the 2FA namespaces.
_FAIL_CLOSED_KEY_PREFIXES += ("admin_login_account:",)

# Bearer-token verification is the online-guess chokepoint for session and API
# tokens: both verifier mirrors charge every candidate token presented from a
# source to ``token_verify:<ip>`` before any cache or DB lookup, and neither
# verification route carries a per-route ``@rate_limit``. For an unregistered
# namespace a Valkey fault does not raise here -- it inherits the global
# ``fail_open_on_backend_error`` override and hands back an allowance, so one
# config line plus a limiter outage leaves token verification (and candidate-
# token guessing from that source) unbounded. Keep it fail-closed.
_FAIL_CLOSED_KEY_PREFIXES += ("token_verify:",)
# Pre-upgrade WebSocket handshake floods are charged under
# ``websocket:handshake:`` by the gateway handshake guard. They are a pre-auth
# connection/task-exhaustion budget, so a limiter fault must deny the upgrade
# even when an operator armed the global fail-open override; a per-process
# fallback would give every worker its own full flood budget under
# --scale backend=N.
_FAIL_CLOSED_KEY_PREFIXES += ("websocket:handshake:",)
# The interaction-callback route is anonymous: the interaction token in the
# path is the only credential presented, and its per-source budget
# (``applications:interaction-callback:ip:<principal>``) is the sole bound on
# callback floods / token guessing there -- there is no account-scoped budget
# behind it to fall back on, unlike admin login. Unregistered, a Valkey fault
# plus the global ``fail_open_on_backend_error`` override would hand back an
# allowance on every anonymous callback and reopen unlimited floods. Keep the
# whole namespace fail-closed like the other bearer-token budgets.
_FAIL_CLOSED_KEY_PREFIXES += ("applications:interaction-callback:",)
# The per-source admin-login throttle (``admin_login:<principal>``) is the
# first budget charged on every admin password attempt, before the account
# lookup. It is the ONLY budget on the unknown-username path (which burns a
# dummy Argon2 verify to stay timing-uniform), and the per-source flood bound
# in front of the account budget on the known-user path. Unregistered, a
# Valkey fault plus the global ``fail_open_on_backend_error`` override hands
# back an allowance on every attempt from that source, reopening unlimited
# admin-login floods / dummy-Argon2 burns. Register it fail-closed like the
# account budget; the fresh-install local-fallback carve-out below keeps a
# deployment that never configured a shared store able to authenticate.
_FAIL_CLOSED_KEY_PREFIXES += ("admin_login:",)
# Exact-username discovery (``GET /users/search``) is an existence oracle:
# 200 with a public profile for a real name, generic 404 otherwise. Its
# per-user budget (``user_discovery:<user id>``, 10/min) is the only
# dedicated bound on that oracle -- the discovery helper already documents
# that a limiter which cannot be evaluated must deny (503) rather than
# reopen unlimited enumeration, but that guard only fires on a raised
# exception. A Valkey fault does not raise here: unregistered, it inherits
# the global ``fail_open_on_backend_error`` override and hands back an
# allowance on every lookup, so one config line plus a limiter outage
# reopens unlimited username enumeration (and removes the in-process
# fallback bound under --scale backend=N). Register it fail-closed like
# the other guessing budgets; unlike admin login there is no
# fresh-install authentication path riding on it, so it gets no
# disabled-limiter local-fallback carve-out.
_FAIL_CLOSED_KEY_PREFIXES += ("user_discovery:",)
# The per-user search budget (``search:per_user:<user id>``, default 60/min)
# is charged by ``RateLimitMixin._check_rate_limit`` before every message /
# server / user search. Its comment already claims the shared counter
# "fails closed on a backend error, so neither multiplication is possible",
# but that only fires on a raised exception: unregistered, a Valkey fault
# inherits the global ``fail_open_on_backend_error`` override and hands back
# a full allowance on every lookup, and a wholly unavailable store degrades
# to a per-process dict multiplied by the worker count. User search is an
# enumeration oracle (partial-username directory scan plus exact-email
# blind-index lookup returning the matched account), and its scope gate
# calls it a roster-enumeration oracle, so this budget must be registered
# fail-closed like ``user_discovery:``. It shares the admin-login
# disabled-limiter local-fallback carve-out below: the carve-out only
# applies when no shared store was ever configured (the documented
# single-instance deployment, where the in-process counter is the normal
# backing and the self-test boots without external services), never to a
# configured-but-unavailable store or to a backend fault, both of which
# still deny.
_FAIL_CLOSED_KEY_PREFIXES += ("search:per_user:",)
# The per-user search-suggestions budget (``search:suggestions:<user id>``,
# 300/min) is the only bound on autocomplete cache misses: each distinct
# prefix runs a GROUP BY over the caller's whole search history (see
# ``_check_suggestion_rate_limit`` in src/api/routes/search.py). Unregistered,
# a Valkey fault inherits the global ``fail_open_on_backend_error`` override
# and hands back a full allowance on every keystroke, reopening that read
# amplifier, and a configured-but-unavailable store degrades to a
# per-process dict multiplied by the worker count. Register it fail-closed
# like ``search:per_user:`` and share its disabled-limiter local-fallback
# carve-out: the carve-out only applies when no shared store was ever
# configured (the documented single-instance deployment, where the
# in-process counter is the normal backing), never to a
# configured-but-unavailable store or to a backend fault.
_FAIL_CLOSED_KEY_PREFIXES += ("search:suggestions:",)

# A deployment that never configured a shared store may use the documented
# single-instance in-process counter, but that exception is deliberately
# limited to the admin login budgets (per-source and PASSWORD account)
# and the per-user search / search-suggestions budgets: without it a fresh
# install cannot authenticate at all, and a no-store self-test cannot
# search. Every other
# bearer-credential budget (invite / ticket guesses, admin 2FA, token
# verification, websocket handshakes, interaction callbacks, username
# discovery, per-user search, search suggestions) must
# keep its fail-closed guarantee even with no shared store -- a per-process
# dict would multiply those budgets by the worker count, and the global
# fail-open override would remove the bound entirely.
_DISABLED_LIMITER_LOCAL_FALLBACK_PREFIXES = (
    "admin_login_account:",
    "admin_login:",
    "search:per_user:",
    "search:suggestions:",
)


def _shared_limiter_disabled() -> bool:
    """Whether the deployment has no shared limiter configured at all.

    A disabled Valkey is not an outage: no shared store was ever part of the
    deployment, so the documented single-instance, in-process counter is the
    normal backing for every limiter. Without this distinction a fresh install
    (and the self-test, which deliberately boots without external services)
    denied its own admin password change and login because the account budget
    was registered fail-closed, leaving no admin able to authenticate.

    A configured-but-unreachable store still fails closed: there the shared
    answer is required and its absence is a fault.
    """
    try:
        import utils.config as _config

        section = _config.get("valkey") or _config.get("redis") or {}
        return not bool(section.get("enabled", False))
    except Exception:
        return False


def _require_fail_closed() -> bool:
    """Whether production requires limiter faults to deny.

    The core rate-limit backends (``ValkeyStorage`` / ``DatabaseStorage``) and
    the push/2FA guards already treat ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` as a
    hard, deployment-wide switch that forbids any silent degrade of a limiter.
    Honour it here too: without it a Valkey outage either drops every feature
    limiter onto a per-process dict (budget multiplied by the worker count) or
    honours ``fail_open_on_backend_error`` for ordinary keys, reopening the
    abuse corridor the switch exists to keep shut.
    """
    return bool(os.environ.get("PLEXICHAT_REQUIRE_FAIL_CLOSED", ""))


# ``ratelimit:`` is owned exclusively by the token-bucket store
# (``src.core.ratelimit.storage.valkey``). That store bulk-SCANs and
# bulk-DELETEs the whole ``ratelimit:*`` glob for its key cap and reset_all.
# These counters (invite / admin / token-verify / 2FA guess budgets) must live
# in a DIFFERENT top-level namespace or unrelated bucket traffic on any node
# can silently reset a security budget. ``counter:`` does not match that glob.
_COUNTER_KEY_PREFIX = "counter:"


def check_rate_limit(key: str, limit: int, window_seconds: int) -> Tuple[bool, int]:
    """Check if a rate limit has been exceeded.

    Args:
        key: Rate limit key (e.g., "counter:user:123:messages").
        limit: Maximum number of requests allowed.
        window_seconds: Time window in seconds.

    Returns:
        Tuple of (allowed: bool, remaining: int).

    On a limiter backend fault OR a wholly unavailable shared store, keys under
    ``_FAIL_CLOSED_KEY_PREFIXES`` always deny; other keys honour the operator-wide
    ``fail_open_on_backend_error`` override (legacy behaviour) ONLY when
    ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` is unset. When that hard switch is set,
    both a backend fault and a wholly unavailable shared store deny for every
    key instead of degrading to a per-process budget.
    """
    # A negative window makes the timestamp filter `ts > now - window`
    # select nothing (disabling the limiter), and an enormous limit does the
    # same. Bound both before they drive the in-memory/Valkey counter.
    limit = bounded_int(limit, "limit", minimum=1, maximum=1_000_000)
    window_seconds = bounded_int(
        window_seconds, "window_seconds", minimum=1, maximum=86_400
    )

    client = get_client()
    if not client or not is_available():
        if _require_fail_closed() or (
            key.startswith(_FAIL_CLOSED_KEY_PREFIXES)
            and not (
                _shared_limiter_disabled()
                and key.startswith(_DISABLED_LIMITER_LOCAL_FALLBACK_PREFIXES)
            )
        ):
            # A shared limiter that cannot answer must deny for bearer-credential
            # budgets, and for every budget when the deployment-wide hard switch
            # is set. The in-process dict would give each worker its own full
            # budget under ``--scale backend=N`` (and the fail-open config would
            # otherwise drop the budget entirely on a backend error).
            logger.critical(
                "rate-limit shared store unavailable for fail-closed key %s; denying",
                key,
            )
            return False, 0
        global _mem_rate_limits
        full_key = f"{_COUNTER_KEY_PREFIX}{key}"
        now = time.time()

        with _mem_rate_limits_lock:
            # Touch the key first so a still-active counter is never chosen as
            # the eviction victim when the map is at its hard cap.
            if full_key in _mem_rate_limits:
                _mem_rate_limits.move_to_end(full_key)

            if len(_mem_rate_limits) >= _MEM_RATE_LIMIT_MAX_KEYS:
                logger.debug("Cleaning up in-memory rate limit cache")
                # First drop stale counters older than an hour...
                for k in list(_mem_rate_limits.keys()):
                    entry = _mem_rate_limits.get(k)
                    if entry and entry[-1] < now - 3600:
                        del _mem_rate_limits[k]
                # ...then enforce the hard cap even when every counter is
                # fresh, evicting the least-recently-used keys so a burst of
                # distinct keys cannot grow the map without bound.
                while len(_mem_rate_limits) >= _MEM_RATE_LIMIT_MAX_KEYS:
                    _mem_rate_limits.popitem(last=False)

            timestamps = [
                ts
                for ts in _mem_rate_limits.get(full_key, [])
                if ts > now - window_seconds
            ]

            if len(timestamps) < limit:
                timestamps.append(now)
                _mem_rate_limits[full_key] = timestamps
                return True, limit - len(timestamps)
            _mem_rate_limits[full_key] = timestamps
            return False, 0

    full_key = f"{_COUNTER_KEY_PREFIX}{key}"

    try:
        raw_current = client.eval_lua(
            _INCR_EXPIRE_SCRIPT, [full_key], [window_seconds]
        )
        # A fractional float must not truncate into an allow verdict:
        # int(1.5) == 1 would undercount the window (mirrors the lock
        # _script_applied fractional rejection). Integer-valued floats
        # (1.0) keep their previous behaviour.
        if isinstance(raw_current, float) and not raw_current.is_integer():
            raise ValueError(f"unexpected counter result {raw_current!r}")
        current = int(raw_current)
        remaining = max(0, limit - current)
        allowed = current <= limit
        return allowed, remaining
    except (ValkeyOperationError, TypeError, ValueError, OverflowError) as e:
        # An unreadable script result (TypeError/ValueError from int()) is
        # the same backend fault as a failed EVAL: the atomic script either
        # recorded nothing or its count cannot be trusted, so this path must
        # never fall through to a recording fallback tier (the in-memory
        # dict above serves only the no-shared-store path). It denies below,
        # or honours the operator fail-open override for legacy keys exactly
        # like a ValkeyOperationError -- mirroring the antispam counter fix.
        logger.warning(f"Rate limit check failed for {key}: {e}")
        # A limiter backend error must not silently reopen an abuse corridor.
        # Security-critical namespaces NEVER fail open, and the deployment-wide
        # PLEXICHAT_REQUIRE_FAIL_CLOSED switch forbids it for every key. Only
        # legacy, non-critical keys on deployments without the hard switch even
        # consult the global override.
        fail_open = not key.startswith(_FAIL_CLOSED_KEY_PREFIXES)
        if fail_open and _require_fail_closed():
            fail_open = False
        if fail_open:
            try:
                import utils.config as _config

                fail_open = bool(
                    _config.get("rate_limiting", {}).get(
                        "fail_open_on_backend_error", False
                    )
                )
            except Exception as feature_error:
                # No feature override means no limit; the reason is recorded.
                logger.debug(f"rate-limit feature lookup failed: {feature_error}")
                fail_open = False
        if fail_open:
            return True, limit
        return False, 0


# Broker deletes are chunked so one reset cannot build a giant DEL command and
# block the shared backend, mirroring cache operations._INVALIDATE_DELETE_BATCH.
_COUNTER_DELETE_BATCH = 500


def _shared_counter_teardown(pattern: str, *, exact: bool = False) -> bool:
    """Drop rate-limit counter keys from the authoritative shared tier.

    Returns ``True`` when the shared record is gone (or there was no shared
    tier to reconcile). A broker error returns ``False`` so callers keep their
    local counter state instead of reporting a reset the shared store never
    saw -- the same fail-closed ordering as session/connection/lease release
    and namespace cache invalidation.
    """
    client = get_client()
    if not client or not is_available():
        # No authoritative tier: fall back to the generic local cache tier.
        if exact:
            cache_delete(pattern)
        else:
            invalidate_pattern(pattern)
        return True
    try:
        keys = [pattern] if exact else list(client.keys(pattern) or [])
        for start in range(0, len(keys), _COUNTER_DELETE_BATCH):
            client.delete(*keys[start : start + _COUNTER_DELETE_BATCH])
    except ValkeyOperationError as e:
        logger.warning(f"Rate limit counter teardown failed for {pattern}: {e}")
        return False
    return True


def reset_rate_limit(key: str) -> bool:
    """Reset a rate limit counter.

    Args:
        key: Rate limit key.

    Returns:
        True if reset successfully.

    The authoritative shared delete runs BEFORE local counter ownership is
    dropped. ``check_rate_limit`` reads the shared counter whenever Valkey is
    available, so popping ``_mem_rate_limits`` first left a failed broker
    delete with the shared counter still live while this worker had already
    reported the reset done and forgotten its local state. Local eviction is
    now conditional on shared teardown success (fail closed), mirroring the
    session/connection/lease and namespace-cache release paths.
    """
    global _mem_rate_limits
    full_key = f"{_COUNTER_KEY_PREFIX}{key}"
    if not _shared_counter_teardown(full_key, exact=True):
        return False
    with _mem_rate_limits_lock:
        _mem_rate_limits.pop(full_key, None)
    return True


def reset_rate_limit_prefix(prefix: str) -> int:
    """Reset every rate-limit counter whose key starts with ``prefix``.

    ``reset_rate_limit`` needs the exact key, which callers that no longer
    track the ids they limited (for example the search manager, whose budget
    is now a shared atomic counter) cannot supply. This drops the whole
    namespace instead.

    Args:
        prefix: Key prefix, without the ``counter:`` storage prefix.

    Returns:
        Number of in-process counters dropped (``0`` when the authoritative
        shared teardown failed, so a caller never reports a release the
        shared store did not see).

    The shared ``counter:*`` keys are deleted first; local counters are
    evicted only once that teardown succeeds. A broker failure leaves both
    the shared counter and the local counter live so the reset can be retried.
    """
    global _mem_rate_limits
    storage_prefix = f"{_COUNTER_KEY_PREFIX}{prefix}"
    if not _shared_counter_teardown(f"{storage_prefix}*"):
        return 0
    with _mem_rate_limits_lock:
        stale = [k for k in _mem_rate_limits if k.startswith(storage_prefix)]
        for stale_key in stale:
            _mem_rate_limits.pop(stale_key, None)
    return len(stale)
