"""ID-token validation must not stall the event loop.

``_validate_id_token_claims`` begins with the pinned-JWKS signature check; on
a cache miss that fetches the JWKS over the network with blocking ``urllib``
(bounded only by the 10 s client timeout). ``oauth_callback`` is an async
handler, so validating inline froze the whole worker for the fetch. The
callback now awaits ``_validate_id_token_claims_off_loop``, which dispatches
the same validation through the threadpool.
"""

import ast
import asyncio
import inspect
import time

import pytest

from src.api.routes.auth import oauth as oauth_mod


@pytest.mark.auth
@pytest.mark.asyncio
async def test_claim_validation_does_not_stall_the_event_loop(monkeypatch):
    """A slow validation (stand-in for the JWKS fetch) must not block the loop."""

    def blocking_validate(*args, **kwargs):
        time.sleep(0.3)

    monkeypatch.setattr(oauth_mod, "_validate_id_token_claims", blocking_validate)

    lags = []
    done = False

    async def ticker():
        while not done:
            started = time.perf_counter()
            await asyncio.sleep(0.01)
            lags.append(time.perf_counter() - started - 0.01)

    task = asyncio.create_task(ticker())
    await asyncio.sleep(0)  # let the ticker take its first sample
    await oauth_mod._validate_id_token_claims_off_loop(
        {}, {}, "google", "client-id", "header.payload.signature", {}
    )
    done = True
    await task

    assert lags, "ticker never sampled"
    # Called inline, the 0.3 s validation shows up as a ~0.3 s lag sample.
    assert max(lags) < 0.1, f"event loop stalled for {max(lags):.3f}s"


@pytest.mark.auth
@pytest.mark.asyncio
async def test_wrapper_dispatches_the_real_validator(monkeypatch):
    """The wrapper hands the real validator (not a copy of its checks) to the pool."""
    calls = []

    async def fake_run_in_threadpool(func, *args, **kwargs):
        calls.append((func, args, kwargs))

    monkeypatch.setattr(oauth_mod, "run_in_threadpool", fake_run_in_threadpool)
    await oauth_mod._validate_id_token_claims_off_loop(
        {"alg": "RS256"}, {"sub": "s"}, "google", "cid", "tok", {"google": {}}
    )

    assert len(calls) == 1
    func, args, kwargs = calls[0]
    assert func is oauth_mod._validate_id_token_claims
    assert args == (
        {"alg": "RS256"},
        {"sub": "s"},
        "google",
        "cid",
        "tok",
        {"google": {}},
    )
    assert kwargs == {}


@pytest.mark.auth
def test_callback_awaits_the_off_loop_validator():
    """Pin the call site: the callback must not call the blocking validator directly."""
    tree = ast.parse(inspect.getsource(oauth_mod.oauth_callback))
    called = {
        ast.unparse(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)
    }
    assert "_validate_id_token_claims_off_loop" in called
    assert "_validate_id_token_claims" not in called
