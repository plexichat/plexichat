"""Concurrent cold misses of the presence read cache must coalesce.

``_get_visible_presence_cached`` is the ``@cached(ttl=5, l1_ttl=2,
prefix="presence_read_api")`` tier behind ``GET /users/{id}/presence``. A
five-second TTL on a hot poll means the key expires constantly, and every
expiry N in-flight requests for the same credential/target re-run the loader
-- two uncached block lookups plus a presence fetch and response render --
against the backing store. That is a recurring thundering herd exactly where
the cache exists to avoid one.

The decorator already offers in-process single-flight and a bounded
stale-while-revalidate window; this module pins that the presence read cache
uses both, and that N concurrent cold misses collapse to one loader call.
Against a slow loader the uncoalesced cost is N x loader latency; pre-fix this
test reports one loader call per caller.
"""

from __future__ import annotations

import ast
import threading
import time
from pathlib import Path

import pytest

import src.api as api
from src.api.routes import presence as presence_routes
from src.api.routes.presence import _PRESENCE_READ_PREFIX
from src.core.auth.models import AccountType, TokenInfo
from src.core.database.cache import decorators
from src.core.database.cache.decorators import reset_flight_state_internal
from src.core.database.cache.operations import invalidate_pattern
from src.core.database.cache.serialization import generate_cache_key
from src.core.presence.models import Presence, UserStatus
from src.tests._conftest.waiting import wait_until

pytestmark = [pytest.mark.unit]

_N = 12
_VIEWER = 4242
_TARGET = 9001
_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET_MODULE = "src/api/routes/presence.py"


def _token(uid: int) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=f"user-{uid}",
        account_type=AccountType.USER,
    )


class _SlowPresence:
    """Counting presence stand-in whose first load blocks on a gate."""

    def __init__(self) -> None:
        self.calls = 0
        self._lock = threading.Lock()
        self.entered = threading.Event()
        self.gate = threading.Event()

    def get_visible_presence(self, viewer_id: int, target_id: int) -> Presence:
        with self._lock:
            self.calls += 1
        self.entered.set()
        self.gate.wait(timeout=5)
        return Presence(
            user_id=target_id,
            status=UserStatus.ONLINE,
            custom_status=None,
            activity=None,
            last_seen=1234,
            updated_at=5678,
        )


@pytest.fixture(autouse=True)
def _clean_state():
    reset_flight_state_internal()
    invalidate_pattern(f"{_PRESENCE_READ_PREFIX}:*")
    yield
    reset_flight_state_internal()
    invalidate_pattern(f"{_PRESENCE_READ_PREFIX}:*")


def _cached_kwargs() -> dict:
    tree = ast.parse((_REPO_ROOT / _TARGET_MODULE).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        if node.name != "_get_visible_presence_cached":
            continue
        for deco in node.decorator_list:
            if (
                isinstance(deco, ast.Call)
                and getattr(deco.func, "id", None) == "cached"
            ):
                return {
                    kw.arg: (
                        kw.value.value
                        if isinstance(kw.value, ast.Constant)
                        else ast.unparse(kw.value)
                    )
                    for kw in deco.keywords
                }
    raise AssertionError("_get_visible_presence_cached @cached decorator not found")


def test_presence_read_cache_is_single_flight_and_swr() -> None:
    """The hot 5 s presence render carries both stampede guards."""
    kwargs = _cached_kwargs()
    assert kwargs.get("prefix") == "_PRESENCE_READ_PREFIX"
    assert kwargs.get("l1_ttl") == "_PRESENCE_READ_L1_TTL"
    assert kwargs.get("single_flight") is True
    assert kwargs.get("stale_while_revalidate") is True


def test_concurrent_cold_misses_collapse_to_one_loader(monkeypatch) -> None:
    slow = _SlowPresence()
    monkeypatch.setattr(api, "get_presence", lambda: slow)
    token = _token(_VIEWER)
    barrier = threading.Barrier(_N)
    results: list = []
    errors: list = []

    def worker() -> None:
        barrier.wait()
        try:
            results.append(
                presence_routes._get_visible_presence_cached(
                    user_id=_TARGET, current_user=token
                )
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    started = time.monotonic()
    threads = [
        threading.Thread(target=worker, name=f"presence-sf-{i}") for i in range(_N)
    ]
    for t in threads:
        t.start()

    # The leader is inside the loader; give every other caller time to reach
    # the cold-miss path (pre-fix: stacked in the loader, post-fix: waiting on
    # the shared flight) before releasing it.
    assert slow.entered.wait(timeout=5)
    time.sleep(0.3)
    slow.gate.set()
    for t in threads:
        t.join(timeout=5)
    elapsed = time.monotonic() - started

    assert not errors, errors
    assert len(results) == _N
    assert all(r["status"] == "online" for r in results)
    assert slow.calls == 1, (
        f"{_N} concurrent cold misses ran the presence loader {slow.calls} times "
        f"(expected 1); uncoalesced cost is {_N} x loader latency (~{elapsed:.2f}s)"
    )


def test_stale_entry_is_served_while_one_refresh_runs(monkeypatch) -> None:
    """Past the 2 s fresh window the L1 copy is served and refreshed once."""
    slow = _SlowPresence()
    slow.gate.set()
    monkeypatch.setattr(api, "get_presence", lambda: slow)
    token = _token(_VIEWER)

    first = presence_routes._get_visible_presence_cached(
        user_id=_TARGET, current_user=token
    )
    assert slow.calls == 1

    # Move the warmed entry into its stale window without sleeping (the L1
    # value itself is still alive: fresh 2 s + stale 5 s from the store).
    key = generate_cache_key(_PRESENCE_READ_PREFIX, user_id=_TARGET, current_user=token)
    now = time.time()
    decorators._swr_meta[key] = (now - 1, now + 10)

    second = presence_routes._get_visible_presence_cached(
        user_id=_TARGET, current_user=token
    )
    assert second == first  # stale body served immediately

    # Exactly one background refresh republished a fresh entry.
    wait_until(
        lambda: decorators._swr_meta.get(key, (0.0, 0.0))[0] > time.time(),
        timeout=5,
        message="stale presence entry was not refreshed in the background",
    )
    assert slow.calls == 2
    third = presence_routes._get_visible_presence_cached(
        user_id=_TARGET, current_user=token
    )
    assert third == first
    assert slow.calls == 2  # fresh hit, no further refresh
