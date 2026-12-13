"""Authoritative config snapshot with a sha256 sidecar and optional signature.

The file + Valkey epoch model only *signals* that config changed; it does not
ship the content, so a fleet whose nodes hold different files will happily
reload divergent documents. This module lets one node publish the resolved
config to a shared store (Valkey) as a snapshot plus a sha256 sidecar, and lets
every other node fetch and verify it, so all nodes converge on byte-identical
content.

Layout (key prefix ``plexichat:``)::

    plexichat:config:snapshot          -> JSON {version, sha, doc, signature}
    plexichat:config:snapshot:sha      -> the sha256 sidecar (string)
    plexichat:config:snapshot:version  -> monotonic version (INCR)

The snapshot is content distribution, not a secret store: it carries the same
document the file holds (already secretref-resolved). The optional HMAC signature
detects a tampered snapshot when a shared ``sign_key`` is configured.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Optional

SNAPSHOT_KEY = "plexichat:config:snapshot"
SNAPSHOT_SHA_KEY = "plexichat:config:snapshot:sha"
SNAPSHOT_VERSION_KEY = "plexichat:config:snapshot:version"


@dataclass(frozen=True)
class Snapshot:
    version: int
    sha: str
    doc: dict
    signature: Optional[str] = None


def config_sha256(doc: Any) -> str:
    """Stable sha256 of a config document (sorted keys, compact JSON)."""
    encoded = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _sign(version: int, sha: str, sign_key: str) -> str:
    message = f"{version}:{sha}".encode("utf-8")
    return hmac.new(sign_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def publish_snapshot(
    client: Any,
    doc: dict,
    *,
    sign_key: Optional[str] = None,
    ttl: Optional[int] = None,
) -> Snapshot:
    """Publish *doc* as the authoritative snapshot; return the stored snapshot."""
    sha = config_sha256(doc)
    version = int(client.incr(SNAPSHOT_VERSION_KEY))
    signature = _sign(version, sha, sign_key) if sign_key else None
    payload = json.dumps(
        {"version": version, "sha": sha, "doc": doc, "signature": signature}
    )
    if ttl:
        client.set(SNAPSHOT_KEY, payload, ex=ttl)
        client.set(SNAPSHOT_SHA_KEY, sha, ex=ttl)
    else:
        client.set(SNAPSHOT_KEY, payload)
        client.set(SNAPSHOT_SHA_KEY, sha)
    return Snapshot(version=version, sha=sha, doc=doc, signature=signature)


def fetch_snapshot(
    client: Any, *, sign_key: Optional[str] = None
) -> Optional[Snapshot]:
    """Fetch and verify the snapshot, or ``None`` when absent/invalid.

    Fails closed: a sha mismatch (doc edited in place) or a bad signature
    returns ``None`` so the caller keeps its file-based config rather than
    loading a tampered document.
    """
    raw = client.get(SNAPSHOT_KEY)
    if raw is None:
        return None
    try:
        if isinstance(raw, (bytes, bytearray)):
            # SECURITY: undecodable bytes from the shared store are a
            # tampered payload, not a crash -- decode inside the fail-closed
            # handler below (UnicodeDecodeError is a ValueError).
            raw = raw.decode("utf-8")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return None
        version = int(payload["version"])
        sha = str(payload["sha"])
        doc = payload["doc"]
        if not isinstance(doc, dict):
            return None
        signature = payload.get("signature")
        if config_sha256(doc) != sha:
            return None
        if sign_key:
            # SECURITY: fail closed on a malformed signature instead of
            # raising. The signature comes from the stored (potentially
            # tampered) payload: ``hmac.compare_digest`` raises ``TypeError``
            # on non-ASCII str operands and on non-str operands, so a
            # non-ASCII or non-string signature must be rejected here rather
            # than escape past the fail-closed contract above. Compare UTF-8
            # encodings -- inside this try, because a JSON ``\ud800`` escape
            # yields a lone-surrogate str whose ``.encode("utf-8")`` raises
            # ``UnicodeEncodeError`` (a ValueError) instead of comparing.
            if not isinstance(signature, str) or not signature:
                return None
            if not hmac.compare_digest(
                signature.encode("utf-8"),
                _sign(version, sha, sign_key).encode("utf-8"),
            ):
                return None
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        # ``OverflowError``: ``int()`` on a JSON number that overflowed to
        # float infinity (``1e999`` / ``Infinity``) raises it, not ValueError.
        return None
    return Snapshot(version=version, sha=sha, doc=doc, signature=signature)
