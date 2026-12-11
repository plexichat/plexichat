"""Tests for the shipped artifact federation transport (PlexiJoin).

Covers the HMAC signature primitive, the real HTTP transport's connection
resolution and payload signing, and the bridge's forward path (traffic
accounting + transport invocation) without touching the network.
"""

from __future__ import annotations

import json

from src.core.artifacts.federation import (
    FederationArtifactBridge,
    HttpFederationTransport,
    _sign_payload,
    verify_payload_signature,
)


def test_sign_payload_round_trip():
    key = "shared-secret"
    body = b'{"artifact_id": 1}'
    sig = _sign_payload(key, body)
    assert verify_payload_signature(key, body, sig) is True


def test_verify_rejects_wrong_key_and_signature():
    body = b"payload"
    sig = _sign_payload("correct-key", body)
    assert verify_payload_signature("wrong-key", body, sig) is False
    assert verify_payload_signature("correct-key", body, "deadbeef") is False
    assert verify_payload_signature(None, body, sig) is False
    assert verify_payload_signature("correct-key", body, None) is False


def test_verify_payload_signature_non_ascii_fails_closed():
    """Non-ASCII presented credential material returns False, never raises.

    ``hmac.compare_digest`` raises TypeError on non-ASCII str operands, so a
    peer-controlled non-ASCII signature/timestamp/nonce must fail closed
    instead of escaping as a crash (same class as the TURN credential fix).
    """
    body = b"payload"
    sig = _sign_payload("correct-key", body, "1700000000", "nonce-1")
    assert (
        verify_payload_signature("correct-key", body, "é" * 64, "1700000000", "nonce-1")
        is False
    )
    assert verify_payload_signature("correct-key", body, sig, "éé", "nonce-1") is False
    assert (
        verify_payload_signature("correct-key", body, sig, "1700000000", "éé") is False
    )
    # Non-string inputs likewise fail closed rather than raising.
    assert verify_payload_signature("correct-key", body, 123) is False
    assert verify_payload_signature(123, body, sig) is False


def test_sign_payload_non_ascii_envelope_does_not_crash():
    """Signer must not raise UnicodeEncodeError on non-ASCII envelope fields.

    ``_signature_material`` encoded timestamp/nonce as ASCII, so signing a
    non-ASCII envelope escaped as ``UnicodeEncodeError`` (and non-string
    input as ``AttributeError``), unlike the UTF-8 already used for the
    shared key and the PlexiJoin manager signer. UTF-8 keeps ASCII
    envelopes byte-identical; the verifier above still rejects non-ASCII
    envelopes outright, so this does not widen acceptance.
    """
    body = b"payload"
    ascii_sig = _sign_payload("correct-key", body, "1700000000", "nonce-1")
    assert _sign_payload("correct-key", body, "é" * 10, "nonce-1") != ascii_sig
    assert _sign_payload("correct-key", body, "1700000000", "éé") != ascii_sig
    # Deterministic: same non-ASCII envelope, same signature.
    assert _sign_payload("correct-key", body, "é" * 10, "nonce-1") == _sign_payload(
        "correct-key", body, "é" * 10, "nonce-1"
    )
    # Verifier still fails closed, so a non-ASCII-signed envelope is not
    # accepted even though the signer can now produce it deterministically.
    non_ascii_sig = _sign_payload("correct-key", body, "é" * 10, "nonce-1")
    assert (
        verify_payload_signature(
            "correct-key", body, non_ascii_sig, "é" * 10, "nonce-1"
        )
        is False
    )
    # Non-string inputs are a TypeError, not a bare AttributeError.
    for bad_args in (
        (None, body, "1700000000", "nonce-1"),
        (123, body, "1700000000", "nonce-1"),
        ("correct-key", body, 123, "nonce-1"),
        ("correct-key", body, "1700000000", 123),
    ):
        try:
            _sign_payload(*bad_args)
        except TypeError:
            pass
        else:
            raise AssertionError(f"expected TypeError for {bad_args!r}")


class _FakePlexiJoin:
    def __init__(self):
        self.connections = {
            1: {"id": 1, "remote_url": "https://peer.example", "shared_key": "k1"},
            2: {"id": 2, "remote_url": "https://peer2.example", "shared_key": "k2"},
        }
        self.traffic = []

    def list_connections(self, status="active"):
        return {
            "connections": list(self.connections.values()),
            "total": len(self.connections),
        }

    def get_connection(self, connection_id):
        return self.connections.get(connection_id)

    def record_traffic(self, connection_id, direction, message_count):
        self.traffic.append((connection_id, direction, message_count))


class _FakeDb:
    def __init__(self, server_id):
        self.server_id = server_id


class _FakeArtifact:
    def __init__(self, server_id):
        self.server_id = server_id


def _patch_get_artifact(monkeypatch, server_id):
    from src.core.artifacts import federation as fed

    monkeypatch.setattr(
        fed, "get_artifact", lambda db, artifact_id: _FakeArtifact(server_id)
    )


def test_bridge_defaults_to_http_transport(monkeypatch):
    pj = _FakePlexiJoin()
    bridge = FederationArtifactBridge(None, pj)
    assert isinstance(bridge._transport, HttpFederationTransport)


def test_bridge_forward_op_invokes_transport_and_accounts(monkeypatch):
    pj = _FakePlexiJoin()
    _patch_get_artifact(monkeypatch, 5)
    bridge = FederationArtifactBridge(_FakeDb(5), pj)

    delivered = []

    def fake_transport(artifact_id, payload, actor_id, connection_ids):
        delivered.append((artifact_id, payload, actor_id, connection_ids))

    bridge.set_federation_transport(fake_transport)

    n = bridge.forward_artifact_op(42, {"op_type": "edit"}, actor_id=9)
    assert n == 2
    assert len(delivered) == 1
    assert delivered[0][0] == 42
    assert delivered[0][1]["op"] == {"op_type": "edit"}
    assert delivered[0][2] == 9
    assert delivered[0][3] == [1, 2]
    # Traffic was recorded against each connection.
    assert sorted(pj.traffic) == [(1, "outbound", 1), (2, "outbound", 1)]


def test_bridge_forward_skips_missing_artifact(monkeypatch):
    pj = _FakePlexiJoin()
    # get_artifact returns None => nothing to forward.
    from src.core.artifacts import federation as fed

    monkeypatch.setattr(fed, "get_artifact", lambda db, artifact_id: None)
    bridge = FederationArtifactBridge(_FakeDb(5), pj)
    assert bridge.forward_artifact_op(42, {"op_type": "edit"}, actor_id=9) == 0
    assert pj.traffic == []


def test_bridge_forward_op_reuses_caller_server_id(monkeypatch):
    """An op from the WS relay must not trigger a second artifact read.

    ``relay_artifact_op`` already fetched the artifact for its access checks
    and passes the owning server id. The bridge used to ignore that and call
    ``get_artifact`` again -- a full row read plus a JSON parse of the
    payload/summary blobs -- for every forwarded op.
    """
    pj = _FakePlexiJoin()
    from src.core.artifacts import federation as fed

    def _must_not_refetch(db, artifact_id):
        raise AssertionError("forward_artifact_op must not re-read the artifact")

    monkeypatch.setattr(fed, "get_artifact", _must_not_refetch)
    bridge = FederationArtifactBridge(_FakeDb(5), pj)

    delivered = []
    bridge.set_federation_transport(
        lambda artifact_id, payload, actor_id, connection_ids: delivered.append(
            connection_ids
        )
    )

    assert bridge.forward_artifact_op(42, {"op_type": "edit"}, 9, server_id=5) == 2
    assert delivered == [[1, 2]]
    assert sorted(pj.traffic) == [(1, "outbound", 1), (2, "outbound", 1)]


def _patch_resolution(monkeypatch, resolved_ip="203.0.113.7"):
    """Stub only DNS; the pinned-target builder runs for real."""
    from src.core.artifacts import federation as fed

    resolutions = []

    def _resolve(url):
        resolutions.append(url)
        return "peer.example", resolved_ip

    monkeypatch.setattr(fed, "resolve_remote_target", _resolve)
    return resolutions


class _ScriptedClient:
    """Stands in for httpx.Client and records every request it is given."""

    def __init__(self, statuses=(200,)):
        self.statuses = list(statuses)
        self.calls = []
        self.client_kwargs = None

    def __call__(
        self, timeout=5.0, trust_env=None, follow_redirects=None, cookies=None
    ):
        # Mirror the kwargs the transport passes to the real httpx.Client. The
        # SSRF gate pins delivery to the approved IP, so the client must not
        # honour proxy environment variables or follow redirects to an
        # unvetted authority, and it must not keep a peer's cookies. Record
        # them so the tests can assert that posture rather than silently
        # swallowing the security-critical arguments.
        self.client_kwargs = {
            "timeout": timeout,
            "trust_env": trust_env,
            "follow_redirects": follow_redirects,
            "cookies": cookies,
        }
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def post(self, url, content=None, headers=None, extensions=None, **kwargs):
        self.calls.append(
            {
                "url": url,
                "content": content,
                "headers": headers,
                "extensions": extensions,
            }
        )
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]

        class _Response:
            status_code = status

        return _Response()


def test_http_transport_posts_to_the_validated_address(monkeypatch):
    """Delivery must connect to the IP the validator cleared, not the name.

    The stored URL is re-resolved by httpx if it is posted as-is, so a
    rebinding peer passes validation as public and then answers with a
    loopback address for the request. The Host header and the TLS SNI carry
    the real name so virtual hosts and certificate checks still work.
    """
    pj = _FakePlexiJoin()
    t = HttpFederationTransport(pj)
    resolutions = _patch_resolution(monkeypatch)

    client = _ScriptedClient()
    import httpx

    monkeypatch.setattr(httpx, "Client", client)

    t._post_with_retry(
        "https://peer.example",
        "k1",
        {"artifact_id": 1, "op": {"op_type": "edit"}},
        "/api/v1/federation/artifact-op",
    )

    assert resolutions == ["https://peer.example/api/v1/federation/artifact-op"]
    assert len(client.calls) == 1
    sent = client.calls[0]
    assert sent["url"] == "https://203.0.113.7:443/api/v1/federation/artifact-op"
    assert sent["headers"]["Host"] == "peer.example"
    assert sent["extensions"]["sni_hostname"] == "peer.example"
    # The pinned connection must not be rerouted through proxy env vars or
    # redirects, either of which would bypass the SSRF gate.
    assert client.client_kwargs["trust_env"] is False
    assert client.client_kwargs["follow_redirects"] is False


def test_http_transport_refuses_a_blocked_remote(monkeypatch):
    from src.core.artifacts import federation as fed

    def _blocked(url):
        raise fed.RemoteURLBlockedError("remote_url blocked: loopback")

    monkeypatch.setattr(fed, "resolve_remote_target", _blocked)
    client = _ScriptedClient()
    import httpx

    monkeypatch.setattr(httpx, "Client", client)

    HttpFederationTransport(_FakePlexiJoin())._post_with_retry(
        "https://127.0.0.1:8443",
        "k1",
        {"artifact_id": 1},
        "/api/v1/federation/artifact-op",
    )

    assert client.calls == []


def test_http_transport_retries_a_rejected_delivery(monkeypatch):
    """A 5xx is not a delivery: it must retry, then report failure."""
    from src.core.artifacts import federation as fed

    _patch_resolution(monkeypatch)
    client = _ScriptedClient(statuses=(503, 502, 500))
    import httpx

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.setattr(fed.time, "sleep", lambda _s: None)

    HttpFederationTransport(_FakePlexiJoin(), max_retries=2)._post_with_retry(
        "https://peer.example",
        "k1",
        {"artifact_id": 1},
        "/api/v1/federation/artifact-op",
    )

    # max_retries=2 means three attempts, and it stops retrying a success.
    assert len(client.calls) == 3


def test_http_transport_stops_after_a_successful_retry(monkeypatch):
    from src.core.artifacts import federation as fed

    _patch_resolution(monkeypatch)
    client = _ScriptedClient(statuses=(500, 200))
    import httpx

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.setattr(fed.time, "sleep", lambda _s: None)

    HttpFederationTransport(_FakePlexiJoin(), max_retries=2)._post_with_retry(
        "https://peer.example",
        "k1",
        {"artifact_id": 1},
        "/api/v1/federation/artifact-op",
    )

    assert len(client.calls) == 2


def test_http_transport_posts_signed_body(monkeypatch):
    pj = _FakePlexiJoin()
    t = HttpFederationTransport(pj)
    _patch_resolution(monkeypatch)

    client = _ScriptedClient()
    import httpx

    monkeypatch.setattr(httpx, "Client", client)

    # Synchronously invoke the private retry loop (no background thread).
    t._post_with_retry(
        "https://peer.example",
        "k1",
        {"artifact_id": 1, "op": {"op_type": "edit"}},
        "/api/v1/federation/artifact-op",
    )

    assert len(client.calls) == 1
    captured = client.calls[0]
    body = captured["content"]
    assert json.loads(body.decode())["artifact_id"] == 1
    headers = captured["headers"]
    sig = headers["x-plexijoin-signature"]
    assert headers["x-plexijoin-timestamp"].isdigit()
    assert headers["x-plexijoin-nonce"]
    assert (
        verify_payload_signature(
            "k1",
            body,
            sig,
            headers["x-plexijoin-timestamp"],
            headers["x-plexijoin-nonce"],
        )
        is True
    )
