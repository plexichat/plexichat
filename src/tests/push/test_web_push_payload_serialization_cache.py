"""Web Push serialises the notification payload once per fan-out, not per device.

``_send_web_push`` used to run

    json.dumps({"title": title, "body": body, "data": data or {}})

for *every* device of *every* user in a notification fan-out.  One announcement
reaches up to ``MAX_BULK_PUSH_USERS * MAX_TOKENS_PER_USER`` devices (1000x10),
all with byte-identical title/body/data, so the same small JSON document was
re-encoded thousands of times.  A bounded LRU keyed by a structural freeze of
those three inputs makes that one encode per distinct payload while keeping the
exact bytes (key order included) and the failure behaviour unchanged.
"""

import json
import sys
import types

import pytest

import src.core.push.manager.web_push as web_push
from src.core.push.manager import PushManager

pytestmark = pytest.mark.unit

CONFIG = {"vapid_private_key": "k", "vapid_subject": "mailto:a@b.c"}
# A literal public IP: the SSRF gate admits it without a second DNS lookup.
ENDPOINT = "https://8.8.8.8/ep"


def _record():
    return {"token": ENDPOINT, "p256dh": "key", "auth": "secret"}


@pytest.fixture
def fake_pywebpush(monkeypatch):
    """Capture what would go on the wire without importing the real transport."""
    seen = []
    pywebpush = types.ModuleType("pywebpush")

    class WebPushException(Exception):
        pass

    def webpush(**kwargs):
        seen.append(kwargs)

    pywebpush.WebPushException = WebPushException
    pywebpush.webpush = webpush
    monkeypatch.setitem(sys.modules, "pywebpush", pywebpush)
    return seen


@pytest.fixture(autouse=True)
def reset_cache():
    # Tolerant of the pre-fix module (no cache yet) so the call-count test below
    # fails on its assertion -- proving the hotspot -- rather than on setup.
    cache = getattr(web_push, "_WEB_PUSH_PAYLOAD_CACHE", None)
    lock = getattr(web_push, "_WEB_PUSH_PAYLOAD_CACHE_LOCK", None)
    stats = getattr(web_push, "_WEB_PUSH_PAYLOAD_STATS", None)
    if cache is not None and lock is not None:
        with lock:
            cache.clear()
            if stats is not None:
                stats["hits"] = 0
                stats["misses"] = 0
    yield


def _count_payload_dumps(monkeypatch):
    """Count only the exact ``{"title", "body", "data"}`` payload encodes."""
    real = json.dumps
    calls = []

    def counting(*args, **kwargs):
        if (
            args
            and isinstance(args[0], dict)
            and set(args[0]) == {"title", "body", "data"}
        ):
            calls.append(args[0])
        return real(*args, **kwargs)

    monkeypatch.setattr(web_push.json, "dumps", counting)
    return calls


class TestWebPushPayloadCache:
    def test_twenty_same_payload_sends_serialize_once(
        self, monkeypatch, fake_pywebpush
    ):
        # MUST FAIL before the fix: 20 identical sends -> 20 json.dumps calls.
        mgr = object.__new__(PushManager)
        mgr._vapid_available = True
        rec = _record()
        calls = _count_payload_dumps(monkeypatch)

        for _ in range(20):
            assert mgr._send_web_push(rec, "t", "b", {"n": "1"}, CONFIG) is True

        assert len(calls) == 1
        assert len(fake_pywebpush) == 20  # every send still went out
        stats = web_push.get_web_push_payload_cache_stats()
        assert stats["misses"] == 1
        assert stats["hits"] == 19

    def test_wire_bytes_are_byte_for_byte_identical(self, monkeypatch, fake_pywebpush):
        mgr = object.__new__(PushManager)
        mgr._vapid_available = True
        rec = _record()
        data = {"z": "1", "a": "2", "deep": {"k": [1, 2, 3]}}

        mgr._send_web_push(rec, "title", "body", data, CONFIG)
        mgr._send_web_push(
            rec, "title", "body", dict(reversed(list(data.items()))), CONFIG
        )

        expected = json.dumps({"title": "title", "body": "body", "data": data})
        # First call used the original key order; a reordered dict is a
        # different structural key and must be encoded independently.
        assert fake_pywebpush[0]["data"] == expected
        assert fake_pywebpush[1]["data"] == json.dumps(
            {
                "title": "title",
                "body": "body",
                "data": dict(reversed(list(data.items()))),
            }
        )
        assert fake_pywebpush[0]["data"] != fake_pywebpush[1]["data"]

    def test_data_or_empty_coercion_is_shared(self, monkeypatch, fake_pywebpush):
        mgr = object.__new__(PushManager)
        mgr._vapid_available = True
        rec = _record()
        calls = _count_payload_dumps(monkeypatch)

        assert mgr._send_web_push(rec, "t", "b", None, CONFIG) is True
        assert mgr._send_web_push(rec, "t", "b", {}, CONFIG) is True

        # None and {} both coerce to {} -- one structural key, one encode.
        assert len(calls) == 1
        assert fake_pywebpush[0]["data"] == fake_pywebpush[1]["data"]

    def test_distinct_payloads_are_encoded_separately(
        self, monkeypatch, fake_pywebpush
    ):
        mgr = object.__new__(PushManager)
        mgr._vapid_available = True
        rec = _record()
        calls = _count_payload_dumps(monkeypatch)

        mgr._send_web_push(rec, "t", "b", {"n": "1"}, CONFIG)
        mgr._send_web_push(rec, "t", "b", {"n": "2"}, CONFIG)
        mgr._send_web_push(rec, "other", "b", {"n": "1"}, CONFIG)

        assert len(calls) == 3

    def test_cache_is_bounded(self, monkeypatch, fake_pywebpush):
        mgr = object.__new__(PushManager)
        mgr._vapid_available = True
        rec = _record()
        for i in range(web_push._MAX_WEB_PUSH_PAYLOAD_CACHE_ENTRIES * 2):
            assert mgr._send_web_push(rec, "t", str(i), None, CONFIG) is True

        stats = web_push.get_web_push_payload_cache_stats()
        assert stats["size"] == stats["max_entries"]
        assert stats["misses"] > stats["max_entries"]


class TestFailClosed:
    def test_non_serializable_value_still_raises_and_is_not_cached(
        self, monkeypatch, fake_pywebpush
    ):
        class NotSerializable:
            pass

        mgr = object.__new__(PushManager)
        mgr._vapid_available = True
        rec = _record()
        with pytest.raises(TypeError):
            mgr._send_web_push(rec, "t", "b", {"bad": NotSerializable()}, CONFIG)
        assert web_push.get_web_push_payload_cache_stats()["size"] == 0

    def test_unhashable_input_falls_back_to_original_behaviour(
        self, monkeypatch, fake_pywebpush
    ):
        # An unhashable title cannot become a cache key; the original
        # json.dumps path must still produce the exact same payload.
        mgr = object.__new__(PushManager)
        mgr._vapid_available = True
        rec = _record()
        assert mgr._send_web_push(rec, ["t"], "b", {"n": "1"}, CONFIG) is True
        assert mgr._send_web_push(rec, ["t"], "b", {"n": "1"}, CONFIG) is True

        assert len(fake_pywebpush) == 2
        assert (
            fake_pywebpush[0]["data"]
            == fake_pywebpush[1]["data"]
            == json.dumps({"title": ["t"], "body": "b", "data": {"n": "1"}})
        )
        assert web_push.get_web_push_payload_cache_stats()["size"] == 0

    def test_package_import_has_no_circular_dependency(self):
        # Importing the full manager (which mixes in both delivery and web_push
        # transports) must still work after adding the module-local cache.
        from src.core.push.manager import PushManager as PM

        assert PM._send_web_push.__module__ == web_push.WebPushMixin.__module__
