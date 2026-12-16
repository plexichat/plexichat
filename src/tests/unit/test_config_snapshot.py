"""Tests for the authoritative config snapshot (sha sidecar + signature)."""

from utils.config.snapshot import (
    config_sha256,
    fetch_snapshot,
    publish_snapshot,
)


class _FakeClient:
    def __init__(self):
        self.store: dict = {}

    def incr(self, key):
        self.store[key] = int(self.store.get(key, 0)) + 1
        return self.store[key]

    def set(self, key, value, ex=None):
        self.store[key] = value

    def get(self, key):
        return self.store.get(key)


def test_sha_is_stable_and_order_independent():
    a = config_sha256({"a": 1, "b": {"c": 2}})
    b = config_sha256({"b": {"c": 2}, "a": 1})
    assert a == b and len(a) == 64


def test_publish_then_fetch_roundtrip():
    client = _FakeClient()
    doc = {"server": {"port": 8000}}
    snap = publish_snapshot(client, doc)
    fetched = fetch_snapshot(client)
    assert fetched is not None
    assert fetched.sha == snap.sha == config_sha256(doc)
    assert fetched.doc == doc
    assert fetched.version == 1


def test_fetch_none_when_absent():
    assert fetch_snapshot(_FakeClient()) is None


def test_fetch_fails_closed_on_tampered_doc():
    client = _FakeClient()
    publish_snapshot(client, {"a": 1})
    # Simulate the stored doc being edited without updating the sha sidecar.
    import json

    payload = json.loads(client.store["plexichat:config:snapshot"])
    payload["doc"]["a"] = 2
    client.store["plexichat:config:snapshot"] = json.dumps(payload)
    assert fetch_snapshot(client) is None


def test_signature_detects_tampering():
    client = _FakeClient()
    publish_snapshot(client, {"a": 1}, sign_key="topsecret")
    assert fetch_snapshot(client, sign_key="topsecret") is not None
    # Wrong key -> fail closed.
    assert fetch_snapshot(client, sign_key="wrong") is None
    # No key configured on a signed snapshot -> reject (must know the key).
    assert fetch_snapshot(client) is not None  # unsigned read is allowed
    assert fetch_snapshot(client, sign_key="wrong") is None


def test_fetch_fails_closed_on_non_ascii_or_non_string_signature():
    """A tampered non-ASCII/non-string signature returns None, never raises.

    ``hmac.compare_digest`` raises ``TypeError`` on non-ASCII str operands
    and on non-str operands, so a stored payload carrying such a signature
    used to escape ``fetch_snapshot`` as a crash instead of the documented
    fail-closed ``None``.
    """
    import json

    for bad_signature in ("é" * 64, 123, ["x"], {"sig": "x"}):
        client = _FakeClient()
        publish_snapshot(client, {"a": 1}, sign_key="topsecret")
        payload = json.loads(client.store["plexichat:config:snapshot"])
        payload["signature"] = bad_signature
        client.store["plexichat:config:snapshot"] = json.dumps(payload)
        assert fetch_snapshot(client, sign_key="topsecret") is None
        # The untampered signature still verifies after the same tampering
        # attempt on a fresh snapshot.
        good = _FakeClient()
        publish_snapshot(good, {"a": 1}, sign_key="topsecret")
        assert fetch_snapshot(good, sign_key="topsecret") is not None


def test_fetch_fails_closed_on_undecodable_stored_bytes():
    """Undecodable stored payload bytes return None, never raise.

    The UTF-8 decode used to sit outside the fail-closed try, so a
    tampered payload of invalid bytes escaped ``fetch_snapshot`` as
    ``UnicodeDecodeError`` instead of returning ``None``.
    """
    client = _FakeClient()
    client.store["plexichat:config:snapshot"] = b"\xff\xfe\x80"
    assert fetch_snapshot(client, sign_key="topsecret") is None
    assert fetch_snapshot(client) is None


def test_fetch_fails_closed_on_surrogate_signature_and_non_dict_doc():
    """Lone-surrogate signatures and non-dict docs return None, never raise.

    A JSON ``\\ud800`` escape in the stored signature decodes to a
    lone-surrogate str whose ``.encode("utf-8")`` raises
    ``UnicodeEncodeError``; that verification sat outside the fail-closed
    handler, so it escaped ``fetch_snapshot`` as a crash. A non-dict payload
    or doc (even with a matching sha) likewise does not satisfy the
    ``Snapshot(doc: dict)`` contract and must be rejected.
    """
    import json

    client = _FakeClient()
    publish_snapshot(client, {"a": 1}, sign_key="topsecret")
    payload = json.loads(client.store["plexichat:config:snapshot"])
    payload["signature"] = "\ud800" * 64
    client.store["plexichat:config:snapshot"] = json.dumps(payload)
    assert fetch_snapshot(client, sign_key="topsecret") is None

    for raw in ("[]", '"x"', "123", "null"):
        bad = _FakeClient()
        bad.store["plexichat:config:snapshot"] = raw
        assert fetch_snapshot(bad, sign_key="topsecret") is None

    bad = _FakeClient()
    doc = [1, 2]
    bad.store["plexichat:config:snapshot"] = json.dumps(
        {"version": 1, "sha": config_sha256(doc), "doc": doc, "signature": None}
    )
    assert fetch_snapshot(bad) is None


def test_fetch_fails_closed_on_overflow_version():
    """A float-overflow version (``1e999``) returns None, never raises.

    JSON parses ``1e999``/``Infinity`` to float infinity, and ``int(inf)``
    raises ``OverflowError`` -- not ``ValueError`` -- so it escaped the
    fail-closed handler even with a doc whose sha matches.
    """
    sha = config_sha256({"a": 1})
    for overflow in ("1e999", "-1e999", "Infinity", "1e400"):
        raw = '{"version": %s, "sha": "%s", "doc": {"a": 1}, "signature": null}' % (
            overflow,
            sha,
        )
        client = _FakeClient()
        client.store["plexichat:config:snapshot"] = raw
        assert fetch_snapshot(client) is None
        assert fetch_snapshot(client, sign_key="topsecret") is None


def test_fetch_fails_closed_on_coerced_version():
    """Bool/float/str versions return None, never a coerced int.

    ``int()`` used to accept ``true``/``1.0``/``1.9``/``"1"`` -- truncating
    1.9 to 1 -- and because the signature is computed over the coerced int,
    a signed payload's version representation could be tampered (1 ->
    true/1.0/"1") while still verifying. A plain-int INCR version (>= 1)
    is the only legitimate form.
    """
    from utils.config.snapshot import _sign

    sha = config_sha256({"a": 1})
    signature = _sign(1, sha, "topsecret")
    for coerced in ("true", "1.0", "1.9", '"1"', "1e2", "0", "-3"):
        raw = '{"version": %s, "sha": "%s", "doc": {"a": 1}, "signature": "%s"}' % (
            coerced,
            sha,
            signature,
        )
        client = _FakeClient()
        client.store["plexichat:config:snapshot"] = raw
        assert fetch_snapshot(client, sign_key="topsecret") is None
        assert fetch_snapshot(client) is None


def test_fetch_fails_closed_on_nonfinite_doc_values():
    """Non-finite numbers inside ``doc`` return None, signed or not.

    ``1e999``/``Infinity``/``NaN`` in the doc parsed to float inf/nan,
    canonicalised through ``config_sha256`` (allow_nan) so the sha (and,
    for a published doc, the signature) matched, and the non-finite values
    were applied as config instead of failing closed.
    """
    import json

    from utils.config.snapshot import _sign

    for doc_raw in (
        '{"a": 1e999}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": NaN}',
        '{"a": [1, {"b": 1e400}]}',
    ):
        sha = config_sha256(json.loads(doc_raw))
        signature = _sign(3, sha, "topsecret")
        raw = '{"version": 3, "sha": "%s", "doc": %s, "signature": "%s"}' % (
            sha,
            doc_raw,
            signature,
        )
        client = _FakeClient()
        client.store["plexichat:config:snapshot"] = raw
        assert fetch_snapshot(client, sign_key="topsecret") is None
        assert fetch_snapshot(client) is None


def test_fetch_fails_closed_on_lone_surrogate_doc():
    """Lone-surrogate strings anywhere in ``doc`` return None.

    A JSON ``\\ud800`` escape decodes to a str no UTF-8 encoding can
    represent. ``config_sha256`` escapes surrogates (``ensure_ascii``), so
    their sha -- and a signature computed over that sha -- still matched
    and the surrogates were returned as the merged config doc.
    """
    import json

    from utils.config.snapshot import _sign

    for doc in ({"a": "\ud800"}, {"\ud800": 1}, {"a": [{"b": "x\udfffy"}]}):
        sha = config_sha256(doc)
        signature = _sign(3, sha, "topsecret")
        raw = json.dumps({"version": 3, "sha": sha, "doc": doc, "signature": signature})
        client = _FakeClient()
        client.store["plexichat:config:snapshot"] = raw
        assert fetch_snapshot(client, sign_key="topsecret") is None
        assert fetch_snapshot(client) is None


def test_fetch_fails_closed_on_malformed_signature_when_unsigned():
    """Non-str / lone-surrogate ``signature`` fails closed even unsigned.

    The signature type was only checked when a ``sign_key`` was configured,
    so an unsigned read returned a ``Snapshot`` whose ``signature`` field
    (typed ``Optional[str]``) held an int/list/dict or a lone-surrogate
    str. A coerced (non-str) ``sha`` must likewise never verify.
    """
    import json

    for bad_signature in (123, ["x"], {"sig": "x"}, "\ud800" * 64):
        client = _FakeClient()
        publish_snapshot(client, {"a": 1}, sign_key="topsecret")
        payload = json.loads(client.store["plexichat:config:snapshot"])
        payload["signature"] = bad_signature
        client.store["plexichat:config:snapshot"] = json.dumps(payload)
        assert fetch_snapshot(client) is None
        assert fetch_snapshot(client, sign_key="topsecret") is None

    for bad_sha in (123, ["x"], {"sha": "x"}, True, None):
        client = _FakeClient()
        publish_snapshot(client, {"a": 1}, sign_key="topsecret")
        payload = json.loads(client.store["plexichat:config:snapshot"])
        payload["sha"] = bad_sha
        client.store["plexichat:config:snapshot"] = json.dumps(payload)
        assert fetch_snapshot(client) is None
        assert fetch_snapshot(client, sign_key="topsecret") is None
