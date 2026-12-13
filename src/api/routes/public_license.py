"""
Public license endpoints - challenge-response license export.

These endpoints allow a holder of the Plexichat licensing private key
(the "signing authority") to remotely verify and download the license
of a running Plexichat instance. They are intentionally unauthenticated
because the cryptographic signature *is* the authentication.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from typing import Any, Dict, Optional, Tuple

from fastapi import APIRouter, HTTPException, Query, status

import utils.logger as logger

router = APIRouter(prefix="/public/license", tags=["Public License"])

_MAX_NONCE_LEN = 128
_MAX_SIGNATURE_LEN = 512
_DEFAULT_TTL_SECONDS = 300

# ``/public/license/challenge`` is unauthenticated and mints a fresh random
# nonce on every call. Without a cap, a single client can pump the challenge
# endpoint in a tight loop and grow the nonce store without bound (an
# in-process dict or thousands of Valkey keys), exhausting memory / the shared
# cache tier. Cap the number of outstanding challenges; issuing beyond the cap
# fails closed with 503 instead of accepting an unbounded write.
_MAX_OUTSTANDING_NONCES = 10_000

# Purging expired nonces is pure memory hygiene: ``consume()`` already rejects
# an expired entry, so correctness never depends on sweeping eagerly. Doing a
# full dict scan on every issue() made the challenge endpoint O(n) in the
# number of outstanding challenges. Amortize the sweep instead: only after a
# threshold of stored nonces AND at most once per interval.
_PURGE_MIN_INTERVAL_SECONDS = 5.0
_PURGE_MIN_NONCES = 64


# ---------------------------------------------------------------------------
# Nonce store
# ---------------------------------------------------------------------------

# Lua script: atomically GET-and-DELETE a key. Returns 1 if the key
# existed (and was therefore consumed), 0 otherwise.
_CONSUME_LUA = """
local v = redis.call('GET', KEYS[1])
if v == false then
    return 0
end
redis.call('DEL', KEYS[1])
return 1
"""


class NonceStore:
    """Thread-safe single-use nonce store with a TTL.

    Nonces are opaque random byte strings. The store keeps each nonce
    mapped to its absolute expiry timestamp; lookups return ``False``
    for unknown, expired, or already-consumed nonces.

    Backed by Valkey when available so the store works across multiple
    API workers. Falls back to an in-process dict when Valkey is not
    configured (single-worker mode only).
    """

    NONCE_KEY_PREFIX = "lic_nonce:"

    def __init__(self, ttl_seconds: int = _DEFAULT_TTL_SECONDS) -> None:
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._nonces: Dict[str, float] = {}
        self._valkey = None
        self._valkey_checked = False
        self._last_purge = 0.0

    def _get_valkey(self):
        """Return the configured Valkey client, or ``None`` if unavailable.

        A client is only returned when it is actually usable (enabled and
        connected on at least one handle). ``get_client()`` returns the
        process-wide instance even when Valkey is disabled or never
        connected, so a bare ``is not None`` check would route the
        single-worker (in-process dict) deployment into the Valkey path
        and fail every ``issue()`` with 503. Callers follow the same
        ``get_client()`` + ``is_available()`` pattern used by the cache
        and rate-limit tiers.

        The lookup is intentionally live (not memoized): the async handle
        may open after this store is created, and a memoized ``None`` or
        disabled handle would pin the wrong backend for the process
        lifetime.
        """
        try:
            from src.core.database.valkey_client import get_client, is_available

            client = get_client()
            if client is None:
                return None
            try:
                if not is_available():
                    return None
            except Exception:
                # Availability probe must never break the in-process
                # fallback; treat probe failure as unavailable.
                return None
            return client
        except Exception as e:
            logger.debug(f"Valkey client unavailable for nonce store: {e}")
            return None

    def _valkey_key(self, nonce: str) -> str:
        return f"{self.NONCE_KEY_PREFIX}{nonce}"

    def issue(self) -> Tuple[str, int]:
        """Generate a new nonce, store it, and return ``(nonce, ttl)``."""
        # Fail closed once the store is saturated. ``len(self)`` reads the
        # authoritative count from Valkey when it is the active backend and
        # the in-process count otherwise, so the cap holds in both modes.
        if len(self) >= _MAX_OUTSTANDING_NONCES:
            logger.error("License challenge nonce store is at capacity")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="License challenge store is at capacity",
            )
        raw = secrets.token_bytes(32)
        nonce = base64.b64encode(raw).decode("ascii")
        valkey_client = self._get_valkey()
        if valkey_client is not None:
            # Fail closed on Valkey errors: do NOT fall through to the
            # in-process store. A split-brain nonce would let an
            # attacker replay a nonce via a different worker.
            try:
                valkey_client.set(self._valkey_key(nonce), "1", ttl=self._ttl_seconds)
                return nonce, self._ttl_seconds
            except Exception as e:
                logger.error(f"Valkey SET failed for license nonce: {e}")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="License challenge store is unavailable",
                )
        now = time.time()
        with self._lock:
            # Amortized sweep: only when enough nonces have accumulated and
            # not more than once per interval. Expired nonces are still
            # rejected by ``consume`` even if they linger in the dict.
            if (
                len(self._nonces) >= _PURGE_MIN_NONCES
                and (now - self._last_purge) >= _PURGE_MIN_INTERVAL_SECONDS
            ):
                self._purge_expired_locked(now)
                self._last_purge = now
            self._nonces[nonce] = now + self._ttl_seconds
        return nonce, self._ttl_seconds

    def consume(self, nonce: str) -> bool:
        """Atomically validate-and-remove a nonce. Returns True on success.

        Fails closed like :meth:`issue`: when Valkey is the active backend
        but the atomic consume errors, an ``HTTPException`` (503) is raised
        instead of returning ``False``. Returning ``False`` would make the
        export endpoint report ``401 Invalid nonce`` for an infrastructure
        outage, misleading the operator and forcing needless re-issues for
        a nonce that was never actually consumed.
        """
        if not nonce:
            return False
        valkey_client = self._get_valkey()
        if valkey_client is not None:
            # Fail closed on Valkey errors: do NOT report the nonce as
            # invalid. A split-brain answer here would either burn a valid
            # nonce's retry (if the DEL landed) or blame the client for a
            # server-side outage (if it did not).
            try:
                result = valkey_client.eval_lua(
                    _CONSUME_LUA, keys=[self._valkey_key(nonce)], args=[]
                )
                # ``_CONSUME_LUA`` returns only integer 1 (consumed) / 0
                # (unknown or already used). Only an exact 1 proves the
                # consume landed: ``bool(int(result))`` read any nonzero
                # garbage (2, -1, "2") as a successful consume, validating
                # a nonce the script never consumed. A malformed verdict
                # is a backend fault like a failed EVAL -- fail closed
                # with 503 below, never True. Mirrors the lock/lease
                # exact ``int == 1`` verdicts.
                if isinstance(result, float) and not result.is_integer():
                    raise ValueError(f"unexpected consume verdict {result!r}")
                verdict = int(result)
                if verdict == 1:
                    return True
                if verdict == 0:
                    return False
                raise ValueError(f"unexpected consume verdict {result!r}")
            except Exception as e:
                logger.error(f"Valkey EVAL failed for license nonce: {e}")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="License challenge store is unavailable",
                )
        with self._lock:
            entry = self._nonces.pop(nonce, None)
            if entry is None:
                return False
            if entry < time.time():
                return False
            return True

    def _purge_expired_locked(self, now: Optional[float] = None) -> None:
        if now is None:
            now = time.time()
        expired = [k for k, v in self._nonces.items() if v < now]
        for k in expired:
            del self._nonces[k]

    def __len__(self) -> int:
        """Return the number of outstanding (unconsumed) nonces.

        When Valkey is the active backend the authoritative count lives
        there, so it is read via ``KEYS`` on the nonce prefix (the nonce
        keyspace is tiny: one key per issued challenge with a short TTL).
        Any Valkey error falls back to the in-process count rather than
        raising, since ``__len__`` is a monitoring/debugging helper and
        must never break request handling.
        """
        valkey_client = self._get_valkey()
        if valkey_client is not None:
            try:
                keys_fn = getattr(valkey_client, "keys", None)
                if callable(keys_fn):
                    found = keys_fn(f"{self.NONCE_KEY_PREFIX}*")
                    if isinstance(found, (list, tuple, set)):
                        return len(found)
            except Exception as e:
                logger.debug(f"Valkey KEYS failed for license nonce count: {e}")
        with self._lock:
            return len(self._nonces)


# Module-level singleton.
nonce_store = NonceStore(ttl_seconds=_DEFAULT_TTL_SECONDS)


# ---------------------------------------------------------------------------
# Public info cache
# ---------------------------------------------------------------------------

# ``/info`` is an unauthenticated reachability check whose payload is derived
# entirely from license state. That state changes rarely and never mid-request,
# so recomputing every field on every call is wasted work. Cache the assembled
# (secret-free) payload for a short TTL: bursts collapse to one computation,
# while ``valid`` still refreshes quickly enough to track license expiry.
_INFO_CACHE_TTL_SECONDS = 5.0
_info_cache: Optional[Tuple[float, Dict[str, Any]]] = None
_info_cache_lock = threading.Lock()


def _copy_info(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return a detached copy so callers cannot mutate the cached payload."""
    copied = dict(payload)
    hosts = copied.get("allowed_hosts")
    if isinstance(hosts, list):
        copied["allowed_hosts"] = list(hosts)
    return copied


def _clear_info_cache() -> None:
    """Drop the cached info payload (used by license hot-swaps and tests)."""
    global _info_cache
    with _info_cache_lock:
        _info_cache = None


# ---------------------------------------------------------------------------
# Public key loading
# ---------------------------------------------------------------------------


# The public key is fixed for the lifetime of a licensing setup. Decode it
# once and reuse it across challenge/info/export requests; keying by the raw
# base64 string means a hot-swap decodes the new key transparently. Bounded so
# a pathological key rotation cannot grow the cache without limit.
_MAX_CACHED_PUBLIC_KEYS = 8
_public_key_cache: Dict[str, bytes] = {}


def _get_public_key_bytes() -> Optional[bytes]:
    """Return the license verification public key as raw bytes."""
    try:
        from src.utils.common_utils.utils.licensing.core import LicenseManager

        key_b64 = getattr(LicenseManager, "_PUBLIC_KEY_BASE64", None)
        if not key_b64:
            logger.error(
                "LicenseManager has no public key configured; "
                "did licensing.setup() run at startup?"
            )
            return None
        cached = _public_key_cache.get(key_b64)
        if cached is not None:
            return cached
        try:
            raw = base64.b64decode(key_b64, validate=True)
        except Exception as e:
            logger.error(f"Configured license public key is not valid base64: {e}")
            return None
        if len(raw) != 32:
            logger.error(
                f"Configured license public key is {len(raw)} bytes, expected 32"
            )
            return None
        if len(_public_key_cache) >= _MAX_CACHED_PUBLIC_KEYS:
            _public_key_cache.clear()
        _public_key_cache[key_b64] = raw
        return raw
    except Exception as e:
        logger.error(f"Failed to load license public key: {e}")
        return None


def _fingerprint() -> Optional[str]:
    """Return a short SHA-256 fingerprint of the public key (first 16 hex chars)."""
    raw = _get_public_key_bytes()
    if raw is None:
        return None
    return hashlib.sha256(raw).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get(
    "/challenge",
    summary="Issue a single-use license challenge nonce",
    responses={
        200: {
            "description": "A fresh nonce and its TTL.",
        },
        503: {"description": "License challenge store is unavailable."},
    },
)
async def get_license_challenge() -> dict:
    """Return a single-use challenge nonce for the export endpoint.

    The caller is expected to sign this nonce with the Plexichat
    license private key and present the signature to
    ``/public/license/export``.
    """
    nonce, ttl = nonce_store.issue()
    return {"nonce": nonce, "ttl_seconds": ttl}


@router.get(
    "/export",
    summary="Export the active license after verifying a signed challenge",
    responses={
        200: {"description": "The full license document."},
        400: {"description": "Malformed nonce."},
        401: {"description": "Missing, unknown, expired, or already-used nonce."},
        403: {"description": "Signature did not verify against the public key."},
        404: {"description": "No license is loaded on this instance (free tier)."},
        503: {
            "description": "License public key is not configured on this instance, "
            "or the challenge store is unavailable."
        },
    },
)
async def export_license(
    nonce: str = Query(
        ..., min_length=1, max_length=_MAX_NONCE_LEN, description="Challenge nonce"
    ),
    signature: str = Query(
        ...,
        min_length=1,
        max_length=_MAX_SIGNATURE_LEN,
        pattern=r"^[A-Za-z0-9+/]+={0,2}$",
        description="Base64 Ed25519 signature of the nonce",
    ),
) -> dict:
    """Verify the signed challenge and return the active license.

    The signature is verified against the same Ed25519 public key that
    is used to verify license signatures. Possession of the matching
    private key is the sole authentication requirement.

    Order of operations is *verify first, consume last* so that an
    attacker who can observe a freshly-issued nonce cannot burn it
    by submitting a garbage signature. The legitimate signing
    authority can simply retry with the original signature.
    """
    try:
        sig_bytes = base64.b64decode(signature, validate=True)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Signature did not verify against the Plexichat public key",
        )
    if len(sig_bytes) != 64:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Signature did not verify against the Plexichat public key",
        )

    public_key_bytes = _get_public_key_bytes()
    if public_key_bytes is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="License public key is not configured on this instance",
        )

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )

        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        try:
            public_key.verify(sig_bytes, nonce.encode("utf-8"))
        except InvalidSignature:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Signature did not verify against the Plexichat public key",
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Signature verification error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Signature verification failed",
        )

    if not nonce_store.consume(nonce):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already-used nonce",
        )

    try:
        from src.utils import licensing as licensing_module

        if licensing_module.is_free_tier():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No license is loaded on this instance (free tier mode)",
            )

        license_dict = licensing_module.to_dict()
        validation = licensing_module.get_validation_result()
        validation_dict = None
        if validation:
            validation_dict = {
                "is_valid": getattr(validation, "is_valid", None),
                "is_expired": getattr(validation, "is_expired", None),
                "is_signature_valid": getattr(validation, "is_signature_valid", None),
                "instance_id": getattr(validation, "instance_id", None),
                "error_message": getattr(validation, "error_message", None),
            }
        return {
            "license": license_dict,
            "validation": validation_dict,
            "instance_id": licensing_module.get_instance_id(),
            "expires_at": licensing_module.get_expiry_timestamp(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to export license: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to read license from server",
        )


@router.get(
    "/info",
    summary="Public info about the licensing system (no secrets)",
    responses={200: {"description": "Boolean describing the licensing system state."}},
)
async def license_info() -> dict:
    """Lightweight, unauthenticated info about the licensing subsystem.

    Returns only booleans and counts; no key material, no license body.
    Useful as a reachability check.
    """
    global _info_cache
    now = time.time()
    with _info_cache_lock:
        cached = _info_cache
    if cached is not None and (now - cached[0]) < _INFO_CACHE_TTL_SECONDS:
        return _copy_info(cached[1])

    try:
        from src.utils import licensing as licensing_module

        result = {
            "available": True,
            "free_tier": licensing_module.is_free_tier(),
            "valid": licensing_module.is_valid(),
            "provisional": licensing_module.is_provisional(),
            "license_type": licensing_module.get_license_type(),
            "allowed_hosts": licensing_module.get_allowed_hosts(),
            "has_instance_id": licensing_module.get_instance_id() is not None,
            "public_key_fingerprint": _fingerprint(),
        }
    except Exception as e:
        logger.debug(f"license_info error: {e}")
        return {"available": False}

    with _info_cache_lock:
        _info_cache = (now, result)
    return _copy_info(result)


__all__ = ["router", "NonceStore", "nonce_store"]
