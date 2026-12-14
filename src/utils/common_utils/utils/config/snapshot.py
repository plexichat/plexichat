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
import math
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


def _reject_nonfinite_constant(token: str) -> float:
    # ``json`` routes the non-standard Infinity/-Infinity/NaN literals here.
    raise ValueError(f"non-finite constant in snapshot payload: {token}")


def _finite_float(token: str) -> float:
    # A numeric token such as ``1e999`` otherwise parses to float infinity.
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite number in snapshot payload: {token}")
    return value


def _contains_lone_surrogate(value: Any) -> bool:
    # A JSON ``\ud800`` escape decodes to a lone-surrogate str that no UTF-8
    # encoding can represent. Walk iteratively so a deeply nested doc cannot
    # turn the check itself into a RecursionError escape.
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return False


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
        # SECURITY: reject non-finite numbers anywhere in the payload --
        # ``1e999``/``Infinity``/``NaN`` inside ``doc`` otherwise parse to
        # float inf/nan, canonicalise via ``config_sha256`` (allow_nan), and
        # are applied as the merged config instead of failing closed.
        payload = json.loads(
            raw,
            parse_constant=_reject_nonfinite_constant,
            parse_float=_finite_float,
        )
        if not isinstance(payload, dict):
            return None
        # SECURITY: require a plain int version (INCR starts at 1). The old
        # ``int()`` coercion accepted bool/float/str forms -- truncating
        # e.g. 1.9 to 1 -- and a signed payload's version representation
        # could be tampered (1 -> true/1.0/"1") while still verifying,
        # because the signature is computed over the coerced int.
        raw_version = payload["version"]
        if type(raw_version) is not int or raw_version < 1:
            return None
        version = raw_version
        # SECURITY: require a plain-str sha (never ``str()``-coerce a
        # number/list/dict into the field the signature is computed over),
        # a dict doc, and a ``str``/``None`` signature. The old ``str(sha)``
        # coercion and the unsigned path's unchecked signature let a
        # tampered payload return a ``Snapshot`` violating its
        # ``sha: str`` / ``signature: Optional[str]`` contract.
        raw_sha = payload["sha"]
        if not isinstance(raw_sha, str):
            return None
        sha = raw_sha
        doc = payload["doc"]
        if not isinstance(doc, dict):
            return None
        signature = payload.get("signature")
        if signature is not None and not isinstance(signature, str):
            return None
        # SECURITY: reject lone surrogates in the doc (keys or values, at
        # any depth) and in sha/signature. ``config_sha256`` escapes them
        # via ``ensure_ascii``, so a surrogate-bearing doc's sha -- and,
        # for a formerly published doc, its signature -- still matched and
        # the surrogates were applied as merged config, where no UTF-8
        # downstream encoding can represent them. A legitimate config
        # document never contains a lone surrogate.
        if (
            _contains_lone_surrogate(doc)
            or _contains_lone_surrogate(sha)
            or (signature is not None and _contains_lone_surrogate(signature))
        ):
            return None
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
