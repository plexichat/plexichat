"""
Outbound webhook delivery engine.

The retry queue (:mod:`src.core.webhooks.retry`) stores outbound
deliveries that could not be completed on the first attempt. This module
turns *due* records into real outbound HTTP calls (with the signing
headers captured at enqueue time) and drives the queue to its terminal
state:

* ``2xx`` responses  -> ``mark_success``
* other status codes -> ``mark_failure`` (schedules the next backoff
  attempt, or dead-letters once the attempt budget is exhausted)
* transport errors   -> ``mark_failure`` with no status (same backoff)

Every POST is sent to the IP the SSRF validator resolved (with the real
hostname carried in ``Host`` and, for HTTPS, in the TLS SNI), so a DNS
rebinding between validation and connect cannot redirect a delivery to an
internal host.

``process_due_retries`` is the scheduler entry point; it is safe to run
periodically from any worker (each due record is atomically claimed via
a conditional ``UPDATE ... SET status='delivering'`` guarded by rowcount,
so concurrent workers can never double-deliver the same record).
"""

import http.cookiejar
import json
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple, cast
from urllib.parse import urlparse

import utils.logger as logger
from src.core.webhooks.url_safety import (
    MAX_REDIRECT_LOCATION_LENGTH,
    redact_url,
    resolve_redirect_target,
    validate_delivery_endpoint,
)

try:
    import httpx
except ImportError:  # pragma: no cover - optional runtime dependency
    httpx = None

DEFAULT_INTERVAL_SECONDS = 30

# A redirect is a fresh SSRF boundary. We follow at most this many hops and
# re-run the full URL gate (including DNS resolution and IP pinning) on each
# one; anything beyond the budget is reported as a failed delivery rather
# than followed further.
MAX_REDIRECTS = 3

# Bound on owned per-hostname pooled clients (see WebhookDeliverer._session).
# Endpoint hostnames are operator-configured, but an unbounded cache would
# retain a connection pool (and SSL context) per distinct hostname forever;
# least-recently-used entries beyond this cap are closed and evicted.
_MAX_POOLED_CLIENTS_PER_HOST_CACHE = 128

# Signing headers captured at enqueue time carry a timestamp; receivers
# enforcing the documented replay window reject deliveries signed more
# than ~5 minutes ago. Retries (especially manual dead-letter retries)
# can legitimately exceed that, so a stored signature older than the
# window is refreshed (or stripped) before the HTTP call.
SIGNATURE_STALE_AFTER_MS = 5 * 60 * 1000

# Per-delivery idempotency key. A retry row id is immutable across every
# attempt of that event->endpoint delivery (including dead-letter retries),
# so sending it on each POST lets a receiver deduplicate side effects when a
# 2xx acknowledgement was lost in transit.
IDEMPOTENCY_HEADER = "X-Plexichat-Event-Id"

# Delivery-time ceilings. Enqueue checks are not enough: a row can be
# persisted by an older version or tampered with after insertion, so the
# payload and every header are bounded again immediately before the POST.
MAX_DELIVERY_PAYLOAD_BYTES = 1024 * 1024
# The response body of an outbound webhook is never used: deliver() needs the
# status code and, on a redirect, the Location header only. A plain
# ``session.post()`` makes httpx read -- and content-decode -- the whole body
# before it returns, so a hostile endpoint could answer with an endless body or
# a gzip/br/zstd bomb and exhaust the delivering worker's memory even though
# the request timeout bounds each socket read. Real clients are driven through
# ``stream()`` instead and at most this many raw (still-encoded) bytes are
# drained: enough to let an ordinary small response release its keep-alive
# connection, far too little to buffer a bomb. Anything larger is left unread
# and the connection is closed.
MAX_DELIVERY_RESPONSE_DRAIN_BYTES = 64 * 1024
MAX_HEADER_NAME_LENGTH = 128
MAX_HEADER_VALUE_LENGTH = 4096
MAX_BATCH_LIMIT = 1000
MAX_INTERVAL_SECONDS = 86400

# Bounded fan-out delivery. A batch of due rows is POSTed concurrently but
# never by more than this many workers, so one slow endpoint cannot stall
# the whole cycle or open an unbounded number of sockets. Every worker still
# runs the full SSRF/signing gate; only the sequential wall-clock wait and
# the head-of-line blocking are removed.
MAX_DELIVERY_CONCURRENCY = 16
DEFAULT_DELIVERY_CONCURRENCY = 8

# When one event fans out to N webhook endpoints, all N retry rows carry the
# same canonical payload JSON string. Delivery used to re-derive the byte size
# of that payload with ``json.dumps`` once per row (N re-encodes of a single
# derived value). Memoize the derived size by that full stored string: it is
# the canonical ``json.dumps(payload, sort_keys=True)`` produced at enqueue,
# so it encodes *every* input to the serialization. A changed payload yields a
# different key and can never observe a stale size. The cache is bounded so a
# flood of distinct payloads cannot retain unbounded JSON strings.
MAX_PAYLOAD_SIZE_CACHE_ENTRIES = 64
# Keys larger than this cannot represent a deliverable payload anyway (the
# delivery bound below is smaller); skipping them keeps a forged oversized
# record from filling the cache with a huge string.
_MAX_PAYLOAD_SIZE_CACHE_KEY_BYTES = MAX_DELIVERY_PAYLOAD_BYTES * 4


class _PayloadSizeCache:
    """Bounded LRU of ``canonical payload JSON -> (size, canonical bytes)``."""

    def __init__(self, max_entries: int = MAX_PAYLOAD_SIZE_CACHE_ENTRIES) -> None:
        self._max_entries = max(1, int(max_entries))
        self._entries: "OrderedDict[str, tuple]" = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, key: str) -> Optional[tuple]:
        """Return ``(size, bytes)``, or ``None`` on a miss (also counted)."""
        entry = self._entries.get(key)
        if entry is None:
            self._misses += 1
            return None
        self._hits += 1
        self._entries.move_to_end(key)
        return entry

    def put(self, key: str, size: int, body: bytes) -> None:
        self._entries[key] = (size, body)
        if len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def stats(self) -> Dict[str, int]:
        """Hit/miss counters and size, for observability and regression tests."""
        return {
            "size": len(self._entries),
            "max_entries": self._max_entries,
            "hits": self._hits,
            "misses": self._misses,
        }


_PAYLOAD_SIZE_CACHE = _PayloadSizeCache()


def _payload_canonical_bytes(payload: Dict[str, Any], raw_json: Any = None) -> bytes:
    """Return the canonical bytes used for the size gate AND the wire body.

    The computation on a miss is byte-for-byte the original
    ``json.dumps(payload, sort_keys=True, separators=(",", ":"))`` call, so the
    security bound is unchanged. ``raw_json`` is only a cache key — never a
    substitute for the computation — and is used only when it is a bounded
    string. The derived bytes are kept beside the size so delivery can POST
    the very bytes it just measured instead of letting the HTTP client
    re-encode the whole payload a second time.
    """
    key: Optional[str] = None
    if (
        isinstance(raw_json, str)
        and raw_json
        and len(raw_json) <= _MAX_PAYLOAD_SIZE_CACHE_KEY_BYTES
    ):
        key = raw_json
        cached = _PAYLOAD_SIZE_CACHE.get(key)
        if cached is not None:
            return cached[1]

    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if key is not None:
        _PAYLOAD_SIZE_CACHE.put(key, len(body), body)
    return body


def _payload_serialized_size(payload: Dict[str, Any], raw_json: Any = None) -> int:
    """Byte count of the canonical serialization used for the bound."""
    return len(_payload_canonical_bytes(payload, raw_json))


def _post_accepts_content(session: Any) -> bool:
    """True when the injected client exposes httpx's ``content=`` POST kwarg.

    Test seams and legacy clients only accept ``json=``; they keep that path.
    """
    kind = type(session)
    cached = _CONTENT_PARAM_CACHE.get(kind)
    if cached is None:
        try:
            import inspect

            cached = "content" in inspect.signature(session.post).parameters
        except (TypeError, ValueError):
            cached = False
        _CONTENT_PARAM_CACHE[kind] = cached
    return cached


_CONTENT_PARAM_CACHE: Dict[type, bool] = {}


# RFC 7230 hop-by-hop headers: these govern the connection itself, never the
# payload, and must not be copied from stored metadata into a new request.
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    }
)

# Credentials, session cookies and trusted-proxy routing hints. A webhook
# endpoint is external: forwarding any of these leaks secrets or lets a
# stored header spoof the caller's identity/source.
_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-plexichat-token",
        "x-webhook-token",
        "x-secret",
        "x-session",
        "x-amz-security-token",
        "x-goog-api-key",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
    }
)

# Transport-owned headers: the delivery engine sets these itself. Letting
# stored metadata override them would allow Host/body-length confusion.
_STRUCTURAL_HEADERS = frozenset(
    {"host", "content-type", "content-length", "accept-encoding", "expect"}
)


# Immutable union of every header that must never be forwarded. The three
# inputs are themselves module-level frozensets, and the delivery idempotency
# header is a constant, so this used to be rebuilt with ``set(...) | ...`` on
# every single delivery attempt. Build it once at import time instead; only
# per-call ``Connection`` tokens require mutation, and those are applied to a
# lazy private copy inside ``sanitize_forwarded_headers``.
_FORWARDED_HEADER_DENY = (
    _HOP_BY_HOP_HEADERS
    | _SENSITIVE_HEADERS
    | _STRUCTURAL_HEADERS
    | {IDEMPOTENCY_HEADER.lower()}
)


def sanitize_forwarded_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    """Return only headers safe to forward to an external webhook endpoint.

    Stored signing headers live in retry metadata that may be stale,
    tampered with, or written by an older version. They must not be able to
    inject credentials, hop-by-hop control headers, proxy-routing hints, or
    override the transport's own ``Host``/``Content-Type``. Header values are
    bounded and checked for control characters at the same point.

    Signing headers (``X-Plexichat-Signature`` / ``X-Plexichat-Timestamp``)
    are deliberately not on any deny list: they are the whole point of the
    delivery.
    """
    # Shared, immutable denylist -- never rebuilt on the delivery hot path.
    # The idempotency header (a case-variant of the server-authored key) is
    # folded into the module-level frozenset above, so a tampered/stale row
    # still cannot smuggle it through. Only Connection tokens extend the deny
    # set, and they collect in ``deny_extra`` so the common case (no Connection
    # header) never copies the frozenset.
    deny_extra: Optional[Set[str]] = None
    pairs = list((headers or {}).items())

    # RFC 7230: a sender may list extra hop-by-hop headers in Connection.
    # Honour that list so, e.g., ``Connection: X-Internal`` cannot smuggle
    # ``X-Internal`` through as an end-to-end header.
    for raw_name, raw_value in pairs:
        if str(raw_name).strip().lower() == "connection":
            for token in str(raw_value).split(","):
                token = token.strip().lower()
                if token:
                    if deny_extra is None:
                        deny_extra = set(_FORWARDED_HEADER_DENY)
                    deny_extra.add(token)  # narrows above

    cleaned: Dict[str, str] = {}
    for raw_name, raw_value in pairs:
        name = str(raw_name)
        value = str(raw_value)
        lowered = name.strip().lower()
        if lowered in _FORWARDED_HEADER_DENY or (
            deny_extra is not None and lowered in deny_extra
        ):
            logger.warning(f"Stripped unsafe header from webhook delivery: {lowered}")
            continue
        if (
            not name
            or len(name) > MAX_HEADER_NAME_LENGTH
            or len(value) > MAX_HEADER_VALUE_LENGTH
            or any(ch in name or ch in value for ch in ("\r", "\n", "\x00"))
        ):
            logger.warning("Dropping an oversized or malformed webhook delivery header")
            continue
        cleaned[name] = value
    return cleaned


class _DiscardingCookieJar(http.cookiejar.CookieJar):
    """A cookie jar that never stores or sends cookies.

    httpx clients keep a persistent cookie jar by default: a
    ``Set-Cookie`` from one webhook endpoint would be stored on the
    long-lived shared delivery client and automatically replayed on
    later requests -- including deliveries to unrelated endpoints for
    unrelated webhooks, and cross-host redirect hops whose stored
    headers this module has just withheld, because the jar adds the
    ``Cookie`` header at the transport layer, below
    :func:`sanitize_forwarded_headers`. IP pinning makes it worse:
    cookies are keyed by the pinned-IP request URL, so a cookie planted
    by one virtual host is replayed to a different virtual host sharing
    that IP. Webhook deliveries are one-shot signed POSTs, never a
    browser session, so response cookies must go nowhere.

    Pass the jar instance itself (not wrapped in ``httpx.Cookies``):
    httpx re-wraps a ``Cookies`` object into a fresh plain jar, silently
    discarding this subclass.
    """

    def extract_cookies(self, response, request):  # noqa: ARG002 - intentionally stateless
        return None

    def add_cookie_header(self, request):  # noqa: ARG002 - intentionally stateless
        return None

    def set_cookie(self, cookie):  # noqa: ARG002 - intentionally stateless
        return None


class _ResponseHead(NamedTuple):
    """Status and headers of a streamed response, kept after the body closes."""

    status_code: int
    headers: Any


class WebhookDeliveryError(Exception):
    """Raised when an outbound webhook delivery fails at the transport level."""


def pinned_request(
    endpoint_url: str, hostname: str, resolved_ip: str
) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    """Return ``(request_url, headers, extensions)`` for an IP-pinned POST.

    ``URLValidator`` resolves the endpoint hostname once and hands back the
    IP it approved. Posting the original URL would make the HTTP client
    resolve the name *again*, so a DNS-rebinding server can answer with a
    public address at validation time and a loopback/private one at connect
    time -- the exact SSRF the validator exists to stop. The media proxy and
    the link-preview service already connect to the resolved IP for this
    reason; outbound webhooks must too.

    The real hostname still has to travel: RFC 7230 requires it in ``Host``
    (bracketed, with the port only when non-default) so virtual hosts route
    correctly, and HTTPS needs it as the TLS SNI / certificate hostname or
    every certificate check fails against a bare IP.

    Rebuilding the URL from parts also drops any ``user:pass@`` userinfo a
    stored endpoint might carry, so credentials are never re-sent.

    The rebuild itself is shared with the other outbound fetchers; this
    wrapper only turns its ``ValueError`` into the delivery error the retry
    queue understands.
    """
    from src.utils.security import pinned_request_target

    try:
        return pinned_request_target(endpoint_url, hostname, resolved_ip)
    except ValueError as exc:
        raise WebhookDeliveryError(f"endpoint URL is unusable: {exc}") from exc


class WebhookDeliverer:
    """POST webhook payloads to external endpoints with stored signing headers.

    Args:
        client: Optional pre-configured HTTP client (testing seam).
        timeout: Per-request timeout when creating the default client.
        signer: Optional ``callable(webhook_id, payload) -> Dict[str, str]``
            used to re-sign deliveries whose captured signing headers are
            older than the replay window (or missing entirely). Typically
            ``WebhookManager.sign_payload``.
        allow_private_network: Testing seam ONLY for loopback end-to-end
            tests; production must keep the strict SSRF default.
        follow_redirects: Follow 3xx responses, but only after re-validating
            each redirect target with the full SSRF gate and re-pinning the
            connection to the newly approved IP.
    """

    def __init__(
        self,
        client: Optional[Any] = None,
        timeout: float = 10.0,
        signer: Optional[Callable[[int, Dict[str, Any]], Dict[str, str]]] = None,
        *,
        allow_private_network: bool = False,
        follow_redirects: bool = True,
    ):
        self._client = client
        # Owned (non-injected) clients are pooled per endpoint hostname --
        # see ``_session``. ``_client`` stays as the compat handle naming
        # the most recently used owned client (or the injected seam).
        self._injected_client = client is not None
        self._clients: "OrderedDict[str, Any]" = OrderedDict()
        self._session_lock = threading.Lock()
        self._timeout = timeout
        self._signer = signer
        self._allow_private_network = allow_private_network
        self._follow_redirects = follow_redirects

        # SECURITY (SSRF on redirect): every 3xx is handled manually in
        # deliver() so the target is re-validated through the full SSRF gate
        # and the connection re-pinned to the newly approved IP. If the HTTP
        # client follows redirects itself, those 3xx responses never reach
        # that gate -- a public -> internal redirect would be followed by the
        # transport with no validation at all. Disable client-side auto-follow
        # on an INJECTED client too (the testing seam), not just on the client
        # we create in _session(), so the manual gate can never be bypassed by
        # a caller handing us an httpx.Client(follow_redirects=True).
        if self._client is not None and hasattr(self._client, "follow_redirects"):
            try:
                self._client.follow_redirects = False
            except Exception:  # best effort: non-httpx seams may be read-only
                logger.debug(
                    "Could not disable follow_redirects on injected webhook client"
                )
        # Proxy environment variables are a second way to defeat the IP pin.
        # With trust_env on, httpx sends the pinned request to HTTP_PROXY/
        # HTTPS_PROXY instead of connecting to the validated address: the TCP
        # connection lands on an authority the SSRF gate never vetted (and an
        # HTTP proxy can answer the request without ever forwarding it). Turn
        # env trust off on injected clients too so a seam cannot reintroduce
        # the bypass; mirrors the Web Push transport's trust_env = False.
        if self._client is not None and hasattr(self._client, "trust_env"):
            try:
                self._client.trust_env = False
            except Exception:  # best effort: non-httpx seams may be read-only
                logger.debug("Could not disable trust_env on injected webhook client")
        # The cookie jar is a third silent-mutation seam on an injected
        # client: httpx stores ``Set-Cookie`` responses in the client's
        # jar and replays them on later requests, below every header
        # gate in this module. Replace any httpx-shaped jar with a
        # discarding one (which also drops anything already stored);
        # non-httpx seams without extract/set_cookie_header are left
        # alone. See _DiscardingCookieJar.
        if self._client is not None and hasattr(self._client, "cookies"):
            try:
                existing_cookies = self._client.cookies
                if hasattr(existing_cookies, "extract_cookies") and hasattr(
                    existing_cookies, "set_cookie_header"
                ):
                    self._client.cookies = _DiscardingCookieJar()
            except Exception:  # best effort: non-httpx seams may be read-only
                logger.debug(
                    "Could not install stateless cookie jar on injected webhook client"
                )

    @staticmethod
    def _peer_pool_key(hostname: Any) -> str:
        """Pool key for one endpoint host: case/trailing-dot insensitive."""
        return str(hostname or "").lower().rstrip(".")

    def _session(self, hostname: Any = "") -> Any:
        """Return the pooled HTTP client for ``hostname``'s deliveries.

        One owned client (one connection pool) per endpoint hostname, never
        shared across hosts. Deliveries are IP-pinned, so the URL httpx
        pools by is ``https://<pinned-ip>:443`` and the real endpoint
        survives only in the ``Host`` header and the ``sni_hostname``
        extension. httpcore pools connections by that URL origin alone
        (scheme/host/port) and applies SNI only when a connection is first
        opened, so a single shared client could hand a signed POST minted
        for host B a warm TLS connection opened (and certificate-checked)
        for host A whenever both names resolve to the same address --
        leaking the replayable signature to A and skipping B's certificate
        verification. This mirrors the federation transports' per-peer
        pools. The no-argument form returns the most recently used owned
        client (building the default-host client when none exists yet) for
        callers/tests that do not name a host. An injected client (the
        testing seam) is returned unchanged for every host: its pooling is
        the caller's responsibility. ``_clients`` is created lazily via
        ``getattr`` so bare ``__new__`` stubs that only set
        ``_client``/``_session_lock`` keep working.
        """
        injected = getattr(self, "_injected_client", None)
        if injected is None:
            # A stub that set only ``_client`` is an injected seam.
            injected = self._client is not None
        if injected:
            return self._client
        key = self._peer_pool_key(hostname)
        clients = getattr(self, "_clients", None)
        if clients is None:
            clients = OrderedDict()
            self._clients = clients
        if not key and self._client is not None:
            return self._client
        client = clients.get(key)
        if client is not None and not getattr(client, "is_closed", False):
            clients.move_to_end(key)
            self._client = client
            return client
        if httpx is None:  # pragma: no cover
            raise WebhookDeliveryError("httpx is not installed")
        evicted: List[Any] = []
        with self._session_lock:
            client = clients.get(key)
            if client is None or getattr(client, "is_closed", False):
                # Explicit rather than implicit: redirects are ours alone, and
                # the environment is never allowed to route the pinned
                # connection through a proxy (see the trust_env note above).
                # The discarding cookie jar (passed as the instance itself,
                # never wrapped in httpx.Cookies -- see _DiscardingCookieJar)
                # keeps a Set-Cookie from one endpoint from being replayed
                # on later deliveries or redirect hops by a pooled client.
                client = httpx.Client(
                    timeout=self._timeout,
                    follow_redirects=False,
                    trust_env=False,
                    cookies=_DiscardingCookieJar(),
                )
                clients[key] = client
                # Bound retained pools: evict least-recently-used hosts.
                while len(clients) > _MAX_POOLED_CLIENTS_PER_HOST_CACHE:
                    _old_key, old_client = clients.popitem(last=False)
                    if old_client is not client:
                        evicted.append(old_client)
            else:
                clients.move_to_end(key)
            self._client = client
        for old_client in evicted:
            try:
                old_client.close()
            except Exception:  # best effort: eviction must not fail delivery
                logger.debug("Could not close evicted webhook client")
        return client

    def _effective_signing_headers(
        self,
        webhook_id: Any,
        payload: Dict[str, Any],
        stored: Dict[str, str],
        payload_bytes: Optional[bytes] = None,
    ) -> Dict[str, str]:
        """Return signing headers fit for THIS delivery attempt.

        Stored headers whose timestamp is older than the replay window are
        replaced with a freshly signed pair when a signer is available, or
        dropped entirely otherwise — a frozen stale timestamp would be
        rejected by receivers as a replay.
        """
        timestamp_header = stored.get("X-Plexichat-Timestamp")
        try:
            signed_at = int(timestamp_header) if timestamp_header else 0
        except (TypeError, ValueError):
            signed_at = 0

        fresh_enough = (
            timestamp_header is not None
            and abs(int(time.time() * 1000) - signed_at) <= SIGNATURE_STALE_AFTER_MS
        )
        if fresh_enough:
            return stored

        if self._signer is not None:
            try:
                sign_bytes = getattr(self._signer, "sign_payload_bytes", None)
                if callable(sign_bytes) and payload_bytes is not None:
                    refreshed = cast(
                        Dict[str, str], sign_bytes(webhook_id, payload_bytes) or {}
                    )
                else:
                    refreshed = self._signer(webhook_id, payload) or {}
                if refreshed:
                    return refreshed
            except Exception as exc:  # signing is best-effort; never block delivery
                logger.warning(
                    f"Failed to refresh webhook signature for {webhook_id}: {exc}"
                )
        # No signer / signing failed: deliver unsigned rather than with a
        # permanently-rejected stale signature.
        return {}

    @staticmethod
    def _post(
        session: Any,
        request_url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        extensions: Dict[str, Any],
        body: Optional[bytes] = None,
    ) -> Any:
        """Issue one POST. The extension kwarg is omitted for plain HTTP."""
        # Send the canonical bytes already derived for the size gate/signature
        # so the large payload is encoded once per delivery, not twice.
        if body is not None and _post_accepts_content(session):
            if extensions:
                return session.post(
                    request_url, content=body, headers=headers, extensions=extensions
                )
            return session.post(request_url, content=body, headers=headers)
        if extensions:
            return session.post(
                request_url, json=payload, headers=headers, extensions=extensions
            )
        return session.post(request_url, json=payload, headers=headers)

    @staticmethod
    def _post_bounded(
        session: Any,
        request_url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        extensions: Dict[str, Any],
        body: Optional[bytes] = None,
    ) -> Any:
        """Issue one POST without materialising the response body.

        Returns an object exposing ``status_code`` and ``headers`` (the only
        fields ``deliver()`` consumes), never the body. Streaming clients are
        driven through ``stream()`` and at most
        :data:`MAX_DELIVERY_RESPONSE_DRAIN_BYTES` raw bytes are read; the raw
        stream is used deliberately so the content decoder never runs on an
        attacker-chosen gzip/br/zstd bomb. Minimal test doubles that expose
        only ``post`` keep the buffered call shape.
        """
        stream: Any = getattr(session, "stream", None)
        if not callable(stream):
            return WebhookDeliverer._post(
                session, request_url, payload, headers, extensions, body
            )

        kwargs: Dict[str, Any] = {"headers": headers}
        if extensions:
            kwargs["extensions"] = extensions
        if body is not None:
            kwargs["content"] = body
        else:
            kwargs["json"] = payload

        stream_call: Any = stream
        with stream_call("POST", request_url, **kwargs) as response:
            drained = 0
            try:
                for chunk in response.iter_raw():
                    drained += len(chunk)
                    if drained > MAX_DELIVERY_RESPONSE_DRAIN_BYTES:
                        break
            except Exception:
                # A broken drain must not mask the status/headers already
                # received; the context manager closes the response anyway.
                logger.debug("Could not drain webhook response body", exc_info=True)
            return _ResponseHead(int(response.status_code), response.headers)

    @staticmethod
    def _redirect_location(response: Any) -> Optional[str]:
        """Read a bounded ``Location`` header, tolerating minimal test clients."""
        headers = getattr(response, "headers", None)
        if not headers:
            return None
        try:
            location = headers.get("Location")
        except Exception:
            return None
        if not location or len(str(location)) > MAX_REDIRECT_LOCATION_LENGTH:
            return None
        return str(location)

    @staticmethod
    def _redirect_changes_host(base_url: str, target_url: str) -> bool:
        """True when a redirect moves the delivery to a different host.

        Host comparison only, normalised for case and a trailing root dot
        (``EXAMPLE.com.`` is the same host as ``example.com``). A scheme or
        port change on the same host is not a host change: the http->https
        upgrade stays on the operator who owns the name, and the reverse
        downgrade is refused earlier by ``resolve_redirect_target``.
        """
        return WebhookDeliverer._normalized_host(
            base_url
        ) != WebhookDeliverer._normalized_host(target_url)

    @staticmethod
    def _normalized_host(url: str) -> str:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            return ""
        return host.lower().rstrip(".")

    @staticmethod
    def _build_target(
        url: str,
        hostname: str,
        resolved_ip: str,
        signing_headers: Dict[str, str],
    ) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
        """Build the IP-pinned ``(url, headers, extensions)`` for one hop.

        Connecting to the IP the validator approved prevents DNS rebinding
        between validation and connect. The loopback test seam passes no IP,
        so it keeps posting the literal URL to the local server it bound.
        """
        request_url = url
        extensions: Dict[str, Any] = {}
        headers = {"Content-Type": "application/json"}
        if resolved_ip:
            request_url, pinned_headers, extensions = pinned_request(
                url, hostname, resolved_ip
            )
            headers.update(pinned_headers)
        # Stored headers are untrusted metadata. Strip hop-by-hop/credential
        # headers and bound values before they are merged into the request;
        # this runs for every redirect hop as well as the original target.
        for key, value in sanitize_forwarded_headers(signing_headers).items():
            headers[str(key)] = str(value)
        return request_url, headers, extensions

    def deliver(self, record: Dict[str, Any]) -> int:
        """Deliver one queued record and return the HTTP status code.

        The endpoint is re-validated immediately before the fetch, and every
        redirect hop is validated again (with a fresh DNS resolution and IP
        pin) before it is followed. A redirect to a private/reserved target
        raises :class:`WebhookDeliveryError` without issuing the second POST.

        Raises:
            WebhookDeliveryError: when the record is malformed, the endpoint
                or a redirect target fails SSRF validation, or the HTTP
                transport fails (connection errors, timeouts...).
        """
        endpoint_url = record.get("endpoint_url")
        payload = record.get("payload")
        if not endpoint_url or not isinstance(payload, dict):
            raise WebhookDeliveryError(
                "retry record missing endpoint_url or a dict payload"
            )
        # Stable across every attempt of this delivery; receivers dedupe on it.
        event_id = record.get("id")

        # Bound the payload at delivery time as well: a tampered/stale queue
        # row must not be able to push an arbitrarily large body downstream.
        # The canonical stored string (when present) keys a bounded cache so a
        # fan-out of one event to N endpoints encodes the shared payload once,
        # not N times; the size itself is still derived from ``payload``.
        try:
            payload_bytes = _payload_canonical_bytes(
                payload, record.get("payload_raw_json")
            )
        except (TypeError, ValueError) as exc:
            raise WebhookDeliveryError("payload is not JSON serializable") from exc
        payload_size = len(payload_bytes)
        if payload_size > MAX_DELIVERY_PAYLOAD_BYTES:
            raise WebhookDeliveryError(
                f"payload exceeds maximum delivery size "
                f"({MAX_DELIVERY_PAYLOAD_BYTES} bytes)"
            )

        # SECURITY (SSRF): re-validate immediately before the fetch. A row
        # persisted by an older version, or mutated after enqueue, must
        # never reach an internal target. Fail closed on validation errors
        # so the record is marked failed/dead-letter instead of delivered.
        try:
            hostname, resolved_ip = validate_delivery_endpoint(
                endpoint_url, allow_private_network=self._allow_private_network
            )
        except ValueError as exc:
            logger.warning(
                f"Refusing webhook delivery to unsafe endpoint "
                f"{redact_url(endpoint_url)}: {exc}"
            )
            raise WebhookDeliveryError(
                "endpoint URL refused by SSRF validation"
            ) from exc

        metadata = record.get("metadata") or {}
        original = metadata.get("original_signing_headers") or {}
        effective = self._effective_signing_headers(
            record.get("webhook_id"), payload, original, payload_bytes
        )

        logical_url = endpoint_url  # hostname-bearing URL for redirect resolution
        # Stored signing/custom headers are minted for the original endpoint
        # host only. They stay forwardable while every hop stays on that
        # host; the first cross-host hop withholds them for the rest of the
        # chain (see the redirect handling below).
        forward_stored_headers = True
        request_url, headers, extensions = self._build_target(
            endpoint_url, hostname, resolved_ip, effective
        )
        if event_id is not None:
            # Set after _build_target's untrusted-header filter so stored
            # metadata cannot strip the key (via a Connection token) or spoof
            # it with a different value.
            headers[IDEMPOTENCY_HEADER] = str(event_id)
        # Pooled per hostname (see _session): each hop, including a
        # cross-host redirect hop, must POST through the client/pool opened
        # for that hop's own hostname, never a warm connection from another
        # host that happens to share the pinned IP.
        current_hostname = hostname

        # The loop always executes at least once (MAX_REDIRECTS >= 0) and the
        # final hop returns internally, so this is only a defensive default
        # for the post-loop return below.
        status = 0
        for hop in range(MAX_REDIRECTS + 1):
            session = self._session(current_hostname)
            try:
                response = self._post_bounded(
                    session, request_url, payload, headers, extensions, payload_bytes
                )
            except Exception as exc:
                # F6: redact credentials/query tokens before the URL hits logs.
                logger.warning(
                    f"Webhook delivery transport error to {redact_url(logical_url)}: {exc}"
                )
                raise WebhookDeliveryError(f"delivery failed: {exc}") from exc

            status = int(response.status_code)
            location = self._redirect_location(response)
            if (
                not self._follow_redirects
                or not (300 <= status < 400)
                or not location
                or hop >= MAX_REDIRECTS
            ):
                return status

            # SECURITY (SSRF): the redirect target is a NEW untrusted URL.
            # Run it through the same gate as the original endpoint -- DNS
            # resolution, private/reserved IP rejection, port/scheme checks
            # -- and pin the next request to the address it approved. A
            # public -> internal redirect can never reach the inner service.
            try:
                redirect_url, next_hostname, next_ip = resolve_redirect_target(
                    logical_url,
                    location,
                    allow_private_network=self._allow_private_network,
                )
            except ValueError as exc:
                logger.warning(
                    f"Refusing webhook redirect to unsafe target "
                    f"{redact_url(location)}: {exc}"
                )
                raise WebhookDeliveryError(
                    "redirect target refused by SSRF validation"
                ) from exc

            logger.debug(
                f"Webhook redirect approved after SSRF re-check: hop {hop + 1}"
            )
            # SECURITY (credential leakage on cross-host redirect): the
            # SSRF gate validates the new host, but validation is not
            # authorisation to hand it the original endpoint's credentials.
            # Re-POSTing the stored headers verbatim would leak the
            # ``X-Plexichat-Signature``/``X-Plexichat-Timestamp`` pair (replayable
            # against the real receiver inside the replay window), any other
            # stored custom header, and the idempotency key to an arbitrary
            # host the endpoint operator chooses to bounce to -- the same
            # class of leak the HTTPS->HTTP downgrade refusal prevents, over
            # TLS to the wrong party instead of plaintext to anyone. Withhold
            # every stored header (only the transport-owned Content-Type/Host
            # from _build_target remain) once the host changes, and never
            # restore them: a later hop back to the original host must not
            # resurrect credentials after an intermediate host has entered
            # the chain. Same-host hops -- including an http->https upgrade,
            # which the downgrade refusal already guards in reverse -- keep
            # the headers, so ordinary trailing-slash/scheme redirects to the
            # endpoint's own host are unaffected.
            if forward_stored_headers and self._redirect_changes_host(
                logical_url, redirect_url
            ):
                forward_stored_headers = False
                logger.debug(
                    "Webhook redirect changed host; withholding stored "
                    "signing headers from the new host"
                )
            logical_url = redirect_url
            current_hostname = next_hostname
            request_url, headers, extensions = self._build_target(
                redirect_url,
                next_hostname,
                next_ip,
                effective if forward_stored_headers else {},
            )
            if event_id is not None and forward_stored_headers:
                headers[IDEMPOTENCY_HEADER] = str(event_id)

        # Redirect budget exhausted: report the last 3xx as a failed delivery.
        return status


def _deliver_one(deliverer: Any, record: Dict[str, Any]) -> Tuple[str, Any]:
    """Normalize one delivery into ``(kind, value)`` without raising."""
    try:
        return ("status", deliverer.deliver(record))
    except WebhookDeliveryError as exc:
        return ("transport", str(exc))
    except Exception as exc:  # defensive: a deliverer bug must not break the loop
        logger.error(f"Unexpected webhook delivery error: {exc}")
        return ("error", str(exc))


def _mark_failed(
    retry_queue: Any,
    record: Dict[str, Any],
    response_status: Optional[int],
    error: Optional[str],
) -> None:
    """Resolve a failed delivery without re-reading counters we already own.

    ``retry_queue`` is normally a ``WebhookRetryQueue``; its fast path reuses
    the ``attempt_count``/``max_attempts`` already loaded by ``SELECT *`` when
    the record was claimed. Wrappers and injected test doubles that only
    implement the original three-argument ``mark_failure`` keep working via the
    fallback, so the queue interface is unchanged.
    """
    fast = getattr(retry_queue, "mark_failure_with_counts", None)
    if callable(fast):
        fast(record, response_status, error)
    else:
        retry_queue.mark_failure(record["id"], response_status, error)


def _renew_claims(retry_queue: Any, records: List[Dict[str, Any]]) -> None:
    """Best-effort owner-guarded renewal of unresolved claim leases.

    A batch of slow endpoints can outlive ``CLAIM_LEASE_MS`` even though each
    single delivery is bounded. Without renewal a sibling re-claims rows this
    worker is still POSTing (duplicate deliveries) and the owner-guarded acks
    for the rows it did deliver match nothing. Renewal is an optimization for
    liveness, never correctness of the current POST, so any failure is logged
    and the delivery continues. Queues without the method (legacy doubles)
    keep the previous lease-expiry behaviour.
    """
    renew = getattr(retry_queue, "renew_claims", None)
    if not callable(renew) or not records:
        return
    try:
        renew([record.get("id") for record in records])
    except Exception as exc:  # renewal must never abort delivery
        logger.debug(f"Webhook claim lease renewal failed: {exc}")


def _apply_outcome(
    retry_queue: Any,
    stats: Dict[str, int],
    record: Dict[str, Any],
    outcome: Tuple[str, Any],
) -> None:
    """Resolve one (already delivered) record in the queue, single-threaded."""
    stats["processed"] += 1
    kind, value = outcome
    if kind == "status":
        if 200 <= value < 300:
            retry_queue.mark_success(record["id"], value)
            stats["delivered"] += 1
        else:
            _mark_failed(retry_queue, record, value, f"HTTP {value}")
            stats["failed"] += 1
    elif kind == "transport":
        stats["transport_errors"] += 1
        stats["failed"] += 1
        _mark_failed(retry_queue, record, None, value)
    else:
        stats["transport_errors"] += 1
        stats["failed"] += 1
        _mark_failed(retry_queue, record, None, "delivery error")


class _LiveAuthority(NamedTuple):
    """Per-page maps resolving the LIVE authority state of a delivery batch."""

    channel_deleted: Dict[Any, Any]
    server_deleted: Dict[Any, Any]
    active_owners: set
    members: set
    servers_with_members: set


def _batch_delivery_authority(
    db: Any, rows: List[Any], load_owners: Callable
) -> _LiveAuthority:
    """Resolve channel/server/owner/member state for a batch of webhook rows.

    Every value is read live on this call; nothing is cached between batches.
    The maps mirror the per-row checks in :func:`filter_authorized_deliveries`
    exactly -- a missing channel/server row stays ambiguous, a tombstone fails
    closed, an owner must be proven active, and a creator with no membership
    row is only suppressed when the server has other members. Any DB error
    propagates so the caller can fall back to the original per-row reads.
    """

    def _key(value: Any) -> Any:
        try:
            return int(value)
        except (TypeError, ValueError):
            return value

    def _field(row: Any, name: str, index: int) -> Any:
        return (
            row.get(name)
            if hasattr(row, "get")
            else (row[index] if len(row) > index else None)
        )

    channel_ids, server_ids, creator_ids, pairs = set(), set(), set(), set()
    for row in rows:
        if not row:
            continue
        channel_id = _field(row, "channel_id", 1)
        server_id = _field(row, "server_id", 2)
        creator_id = _field(row, "creator_id", 0)
        if channel_id is not None:
            channel_ids.add(_key(channel_id))
        if server_id is not None:
            server_ids.add(_key(server_id))
        if creator_id is not None:
            creator_ids.add(_key(creator_id))
            if server_id is not None:
                pairs.add((_key(server_id), _key(creator_id)))

    def _ordered(values: set) -> List[Any]:
        return sorted(values, key=lambda v: (type(v).__name__, str(v)))

    def _fetch_in(template: str, values: set, chunk: int = 500) -> List[Any]:
        out: List[Any] = []
        ordered = _ordered(values)
        for start in range(0, len(ordered), chunk):
            part = ordered[start : start + chunk]
            placeholders = ",".join("?" for _ in part)
            out.extend(
                db.fetch_all(template.format(placeholders=placeholders), tuple(part))
                or []
            )
        return out

    channel_deleted = {
        _key(_field(r, "id", 0)): _field(r, "deleted", 1)
        for r in _fetch_in(
            "SELECT id, deleted FROM srv_channels WHERE id IN ({placeholders})",
            channel_ids,
        )
    }
    server_deleted = {
        _key(_field(r, "id", 0)): _field(r, "deleted", 1)
        for r in _fetch_in(
            "SELECT id, deleted FROM srv_servers WHERE id IN ({placeholders})",
            server_ids,
        )
    }
    active_owners = load_owners(db, _ordered(creator_ids))

    members = set()
    ordered_pairs = sorted(
        pairs,
        key=lambda p: (type(p[0]).__name__, str(p[0]), type(p[1]).__name__, str(p[1])),
    )
    for start in range(0, len(ordered_pairs), 400):
        part = ordered_pairs[start : start + 400]
        tuples = ",".join("(?, ?)" for _ in part)
        flat = tuple(v for pair in part for v in pair)
        for r in (
            db.fetch_all(
                "SELECT server_id, user_id FROM srv_members "
                f"WHERE (server_id, user_id) IN ({tuples})",
                flat,
            )
            or []
        ):
            members.add(
                (_key(_field(r, "server_id", 0)), _key(_field(r, "user_id", 1)))
            )

    # The "any member" fallback is only needed for servers whose creator was
    # NOT found in the pair query, so the common path pays no extra read.
    needs_fallback = set()
    for row in rows:
        if not row:
            continue
        sid = _key(_field(row, "server_id", 2))
        cid = _key(_field(row, "creator_id", 0))
        if sid is not None and (sid, cid) not in members:
            needs_fallback.add(sid)
    servers_with_members = {
        _key(_field(r, "server_id", 0))
        for r in _fetch_in(
            "SELECT DISTINCT server_id FROM srv_members "
            "WHERE server_id IN ({placeholders})",
            needs_fallback,
        )
    }
    return _LiveAuthority(
        channel_deleted, server_deleted, active_owners, members, servers_with_members
    )


def filter_authorized_deliveries(
    db: Any, records: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Drop queued deliveries whose webhook owner is no longer authorized.

    A retry row captures ``webhook_id``, the endpoint and the signed payload at
    ENQUEUE time. The scheduled delivery job runs later, so that id is stale
    authority: the webhook may have been deleted and the creator may have been
    locked/suspended or deleted in the meantime. The synchronous execution
    path re-reads the owner's live state on every call via
    :func:`verify_webhook_owner_active`; the async retry path did not, so a
    queued payload carrying private event data kept being POSTed after the
    owner lost entitlement. The webhook's channel and server scopes are stale
    authority too -- neither deletion cascades to the webhook or retry rows.
    Re-check owner, channel and server LIVE at execution time and FAIL CLOSED:
    any missing/inactive owner, removed channel/server, or lookup error
    suppresses the delivery entirely.
    """
    from src.core.webhooks.manager.crud import (
        load_active_webhook_owner_ids,
        verify_webhook_owner_active,
    )

    allowed: List[Dict[str, Any]] = []

    # PERF: a batch of N due deliveries used to issue N identical
    # ``SELECT ... FROM webhook_webhooks WHERE id = ?`` reads -- the same
    # authoritative row re-loaded once per event before the live authority
    # checks below. Resolve them in one bounded ``WHERE id IN (...)`` pass and
    # give each record its own row. Nothing is cached across passes and no
    # signing key / rotation state is retained: every row is still read live
    # from the DB at execution time, so the fail-closed owner/channel/server/
    # member checks and signature semantics are unchanged. If the batched read
    # is unavailable (legacy DB seam or a transient error), fall back to the
    # original per-row reads so error handling stays identical.
    def _id_key(value: Any) -> Any:
        try:
            return int(value)
        except (TypeError, ValueError):
            return value

    rows_by_id: Dict[Any, Any] = {}
    use_batch = False
    webhook_ids = [
        _id_key(r.get("webhook_id")) for r in records if r.get("webhook_id") is not None
    ]
    if webhook_ids:
        try:
            # Chunk below SQLite's bound-parameter ceiling (MAX_BATCH_LIMIT
            # can be 1000); production Postgres handles these just as well.
            for start in range(0, len(webhook_ids), 500):
                chunk = webhook_ids[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                fetched = db.fetch_all(
                    "SELECT creator_id, channel_id, server_id, id "
                    "FROM webhook_webhooks "
                    f"WHERE id IN ({placeholders})",
                    tuple(chunk),
                )
                for batched_row in fetched or []:
                    row_id = (
                        batched_row["id"]
                        if hasattr(batched_row, "get")
                        else batched_row[3]
                    )
                    rows_by_id[_id_key(row_id)] = batched_row
            use_batch = True
        except Exception as exc:  # pragma: no cover - defensive DB seam
            logger.warning(
                f"Webhook batch owner lookup failed, using per-row reads: {exc}"
            )

    # Resolve every record's authoritative row once (batched above, per-row
    # on fallback), so the live-state batch can be scoped to exactly the
    # channel/server/owner pairs present in this page. A record with no
    # webhook id resolves to None and is suppressed in the loop below.
    resolved_rows = []
    for record in records:
        webhook_id = record.get("webhook_id")
        if webhook_id is None:
            resolved_rows.append(None)
            continue
        if use_batch:
            resolved_rows.append(rows_by_id.get(_id_key(webhook_id)))
        else:
            try:
                resolved_rows.append(
                    db.fetch_one(
                        "SELECT creator_id, channel_id, server_id FROM webhook_webhooks "
                        "WHERE id = ?",
                        (webhook_id,),
                    )
                )
            except Exception:
                resolved_rows.append(None)

    # PERF: the LIVE authority checks used to issue one SELECT per queued
    # delivery (channel, server, owner, membership, plus the "any member"
    # fallback), re-reading the same few rows for every event in the batch.
    # Resolve them in bounded IN passes and keep per-record maps. Fail-closed
    # semantics and delivery order are unchanged; a legacy/transient bulk
    # failure falls back to the original per-row reads, and nothing is
    # cached between calls.
    try:
        live = _batch_delivery_authority(
            db, resolved_rows, load_active_webhook_owner_ids
        )
    except Exception as exc:
        logger.warning(
            f"Webhook live-state batch lookup failed, using per-row reads: {exc}"
        )
        live = None

    allowed: List[Dict[str, Any]] = []
    for record, row in zip(records, resolved_rows):
        webhook_id = record.get("webhook_id")
        try:
            if webhook_id is None:
                raise ValueError("queued delivery has no webhook id")
            if not row:
                raise ValueError("webhook no longer exists")
            if hasattr(row, "get"):
                creator_id = row["creator_id"]
                channel_id = row["channel_id"]
                server_id = row["server_id"]
            else:
                creator_id = row[0]
                channel_id = row[1]
                server_id = row[2]
            # SECURITY: a queued row's channel target is stale authority. A
            # verified soft-delete suppresses the delivery; a missing row is
            # ambiguous and keeps the surrounding owner-reauth fallback.
            if channel_id is not None:
                if live is None:
                    channel_row = db.fetch_one(
                        "SELECT deleted FROM srv_channels WHERE id = ?",
                        (channel_id,),
                    )
                    if channel_row is not None:
                        deleted = (
                            channel_row["deleted"]
                            if hasattr(channel_row, "get")
                            else channel_row[0]
                        )
                        if deleted:
                            raise ValueError("webhook delivery channel was removed")
                elif live.channel_deleted.get(_id_key(channel_id)):
                    raise ValueError("webhook delivery channel was removed")
            # SECURITY: a live channel can still sit in a tombstoned server.
            # Re-read the authoritative server row LIVE and fail closed on a
            # verified tombstone; a missing row stays ambiguous as before.
            if live is None:
                server_row = db.fetch_one(
                    "SELECT deleted FROM srv_servers WHERE id = ?", (server_id,)
                )
                if server_row is not None:
                    server_deleted = (
                        server_row["deleted"]
                        if hasattr(server_row, "get")
                        else server_row[0]
                    )
                    if server_deleted:
                        raise ValueError("webhook delivery server was removed")
            elif live.server_deleted.get(_id_key(server_id)):
                raise ValueError("webhook delivery server was removed")
            # SECURITY: the creator account must still be active. The batched
            # map uses the SAME predicate as verify_webhook_owner_active (see
            # crud.py), so it cannot be more permissive.
            if live is None:
                verify_webhook_owner_active(db, creator_id)
            elif _id_key(creator_id) not in live.active_owners:
                raise ValueError("webhook owner is no longer active")
            # SECURITY: kick/leave/ban never cascades to webhook or retry rows.
            # A verified membership removal suppresses the delivery; a server
            # with NO membership rows at all stays a legacy fixture.
            if live is None:
                member_row = db.fetch_one(
                    "SELECT id FROM srv_members WHERE server_id = ? AND user_id = ?",
                    (server_id, creator_id),
                )
                if not member_row:
                    any_member = db.fetch_one(
                        "SELECT 1 FROM srv_members WHERE server_id = ? LIMIT 1",
                        (server_id,),
                    )
                    if any_member:
                        raise ValueError("webhook creator is no longer a server member")
            elif (_id_key(server_id), _id_key(creator_id)) not in live.members:
                if _id_key(server_id) in live.servers_with_members:
                    raise ValueError("webhook creator is no longer a server member")
        except Exception as exc:
            logger.warning(
                f"Suppressing queued webhook delivery {record.get('id')}: "
                f"owner re-authorization failed: {exc}"
            )
            continue
        allowed.append(record)
    return allowed


def process_due_retries(
    retry_queue: Any,
    deliverer: Optional[WebhookDeliverer] = None,
    limit: int = 100,
    *,
    max_concurrency: int = 1,
    require_live_owner: bool = False,
) -> Dict[str, int]:
    """Deliver all due retry records and update the queue.

    Args:
        retry_queue: A ``WebhookRetryQueue`` instance.
        deliverer: ``WebhookDeliverer`` (or any object with a ``deliver``
            method returning the HTTP status). Defaults to a real
            httpx-based deliverer.
        limit: Maximum number of due records to process in this pass.
        max_concurrency: Upper bound on simultaneous HTTP deliveries. The
            default of 1 keeps the original strictly sequential behaviour;
            the scheduled worker opts in to a bounded pool. Queue updates
            always run on the calling thread in ``due`` order, so DB writes
            keep their original order and no queue state is shared. Every
            delivery still executes the full SSRF and signing gates.
        require_live_owner: When true, re-read every queued delivery's
            owner/channel/server/member authority from the DB at execution
            time and fail closed (drop the record) if any is no longer valid.

    Returns:
        Summary dict with ``processed``, ``delivered``, ``failed`` and
        ``transport_errors`` counts.
    """
    if deliverer is None:
        deliverer = WebhookDeliverer()

    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 100
    limit = max(1, min(limit, MAX_BATCH_LIMIT))
    try:
        max_concurrency = int(max_concurrency)
    except (TypeError, ValueError):
        max_concurrency = 1
    max_concurrency = max(1, min(max_concurrency, MAX_DELIVERY_CONCURRENCY))

    due = retry_queue.get_pending_retries(limit=limit)
    stats = {"processed": 0, "delivered": 0, "failed": 0, "transport_errors": 0}
    if require_live_owner:
        # The scheduled worker must prove CURRENT ownership at execution time;
        # the queued row only carries stale enqueue-time authority. Without a
        # DB handle nothing can be proven, so drop the whole batch.
        db = getattr(retry_queue, "_db", None)
        if db is None:
            logger.warning(
                "Webhook delivery skipped: no database for owner re-authorization"
            )
            return stats
        claimed = due
        due = filter_authorized_deliveries(db, due)
        # Every claimed record must be resolved (see get_pending_retries):
        # a row suppressed here was claimed but never POSTed, so release
        # it instead of abandoning it in 'delivering'. Abandoned rows
        # were re-claimed by the next worker after the lease lapsed,
        # re-suppressed, and re-claimed forever -- their next_retry_at
        # never advanced, so they kept occupying the oldest-first claim
        # slots ahead of deliverable rows. release_claim reschedules
        # the re-check without consuming a delivery attempt. Queues
        # without the method (legacy test doubles) keep the previous
        # lease-expiry behaviour.
        allowed_ids = {id(record) for record in due}
        release_claim = getattr(retry_queue, "release_claim", None)
        if callable(release_claim):
            for record in claimed:
                if id(record) in allowed_ids:
                    continue
                try:
                    release_claim(record["id"])
                except Exception as exc:  # never abort allowed deliveries
                    logger.warning(
                        f"Failed to release suppressed webhook delivery "
                        f"{record.get('id')}: {exc}"
                    )
    if not due:
        return stats

    if max_concurrency == 1 or len(due) == 1:
        for index, record in enumerate(due):
            # Keep the lease of every not-yet-resolved row alive: a slow
            # record earlier in the batch must not let a sibling re-claim
            # (and re-deliver) the rows queued behind it.
            _renew_claims(retry_queue, due[index:])
            _apply_outcome(retry_queue, stats, record, _deliver_one(deliverer, record))
        return stats

    # Bounded parallel POSTs: claims were already made atomically by
    # get_pending_retries, so no two workers can deliver the same row. Results
    # are indexed by position and applied in order on this thread only.
    outcomes: List[Any] = [None] * len(due)
    with ThreadPoolExecutor(
        max_workers=min(max_concurrency, len(due)),
        thread_name_prefix="webhook-delivery",
    ) as pool:
        futures = {
            pool.submit(_deliver_one, deliverer, record): i
            for i, record in enumerate(due)
        }
        unresolved = {i: record for i, record in enumerate(due)}
        for future in as_completed(futures):
            index = futures[future]
            outcomes[index] = future.result()
            unresolved.pop(index, None)
            # Acks run only after every POST finished, so without this the
            # leases of a long batch could all lapse before any ack and every
            # row would be re-delivered by a sibling.
            _renew_claims(retry_queue, list(unresolved.values()))

    for record, outcome in zip(due, outcomes):
        _apply_outcome(retry_queue, stats, record, outcome)
    return stats


class WebhookDeliveryJob:
    """Scheduled background worker that drains the webhook retry queue.

    Mirrors the ``StashCleanupJob`` / ``RetentionCleanupJob`` pattern
    (daemon thread loop): every ``webhooks.delivery_interval_seconds`` it
    calls :func:`process_due_retries` to deliver due records. The interval
    is config-driven and <= 0 disables the worker; failures inside a cycle
    are isolated so one bad delivery never aborts the loop.
    """

    def __init__(self, db: Any, config: Optional[Dict[str, Any]] = None) -> None:
        self._db = db
        self._config = config
        self._is_running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        # ONE queue for the worker's lifetime: rebuilding it per cycle reset
        # WebhookRetryQueue._last_cleanup and defeated the hourly sweep
        # throttle (see run_once).
        self._retry_queue: Optional[Any] = None

    def _interval_seconds(self) -> Optional[int]:
        webhook_cfg = self._config or {}
        interval = webhook_cfg.get(
            "delivery_interval_seconds", DEFAULT_INTERVAL_SECONDS
        )
        try:
            interval = int(interval)
        except (TypeError, ValueError):
            interval = DEFAULT_INTERVAL_SECONDS
        if interval <= 0:
            return None
        # Cap an operator-supplied interval so a typo cannot stall the
        # delivery worker (and its retry backlog) for effectively forever.
        return min(interval, MAX_INTERVAL_SECONDS)

    def _concurrency(self) -> int:
        webhook_cfg = self._config or {}
        raw = webhook_cfg.get("delivery_concurrency", DEFAULT_DELIVERY_CONCURRENCY)
        try:
            n = int(raw)
        except (TypeError, ValueError):
            n = DEFAULT_DELIVERY_CONCURRENCY
        return max(1, min(n, MAX_DELIVERY_CONCURRENCY))

    def start(self) -> None:
        """Start the background delivery loop."""
        if self._is_running:
            return
        if self._db is None:
            logger.info("Webhook delivery job skipped: no database")
            return
        if self._interval_seconds() is None:
            logger.info(
                "Webhook delivery job disabled (delivery_interval_seconds <= 0)"
            )
            return

        thread = self._thread
        if thread is not None and thread.is_alive():
            # A previous stop() timed out. Clearing the stop event for a new
            # thread would also un-cancel the old one, so refuse to start a
            # second writer instead.
            logger.warning(
                "Webhook delivery previous worker is still draining; not starting another"
            )
            return

        self._stop_event.clear()
        self._is_running = True
        self._thread = threading.Thread(
            target=self._run_forever, daemon=True, name="WebhookDeliveryJob"
        )
        self._thread.start()
        logger.info("Webhook delivery job started")

    def _run_forever(self) -> None:
        interval = self._interval_seconds()
        if interval is None:  # start() guarded this; defensive for pyright
            return
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:  # pragma: no cover - defensive
                logger.error(f"Webhook delivery cycle failed: {exc}")
            # Wait on the stop event instead of sleeping in steps: stop()
            # wakes the loop immediately and no further cycle starts once
            # shutdown has begun.
            self._stop_event.wait(interval)

    def run_once(self) -> Dict[str, int]:
        """Run one delivery cycle; returns delivery stats."""
        if self._stop_event.is_set():
            # Shutdown began: never start another delivery batch.
            return {"processed": 0, "delivered": 0, "failed": 0, "transport_errors": 0}
        # Retain ONE queue across cycles. A fresh queue per tick reset
        # ``_last_cleanup`` to 0, so the self-throttled cleanup sweep ran on
        # every 30-second cycle instead of once per CLEANUP_INTERVAL_MS (1h):
        # three full-table statements (DELETE + two UPDATEs) over
        # ``webhook_retry_queue`` each time. Reusing the instance keeps that
        # throttle effective and also keeps the per-worker claim token and
        # column-probe cache stable. The worker drives cycles from a single
        # daemon thread, so no queue state is shared across callers.
        if self._retry_queue is None:
            from src.core.webhooks.retry import WebhookRetryQueue

            self._retry_queue = WebhookRetryQueue(self._db)
        retry_queue = self._retry_queue
        # Re-sign stale/missing delivery signatures with a FRESH timestamp
        # so retried deliveries (auto backoff past the 5-minute replay
        # window, or manual dead-letter retries) are not rejected as
        # replays by receivers. Unavailable manager -> unsigned fallback.
        signer = None
        try:
            from src.core.webhooks import _get_manager

            signer = _get_manager().sign_payload
        except Exception:
            signer = None
        stats = process_due_retries(
            retry_queue,
            WebhookDeliverer(signer=signer),
            max_concurrency=self._concurrency(),
            require_live_owner=True,
        )
        # Expired-record cleanup piggybacks on the delivery cycle (the
        # queue self-throttles via CLEANUP_INTERVAL_MS) so delivered/
        # dead-letter rows and stale 'delivering' claims are reaped
        # without a dedicated scheduler entry point.
        try:
            cleaned = retry_queue.cleanup_expired()
            if cleaned:
                stats["cleaned"] = cleaned
        except Exception as exc:  # cleanup must never break delivery
            logger.debug(f"Webhook retry cleanup failed: {exc}")
        if stats["processed"]:
            logger.info(
                f"Webhook delivery cycle: {stats['processed']} due, "
                f"{stats['delivered']} delivered, "
                f"{stats['failed']} failed"
            )
        return stats

    def stop(self, timeout: float = 5.0) -> bool:
        """Signal the loop and wait (bounded) for the worker thread to finish.

        Returns True when the worker is gone (never started, or joined). The
        loop checks the stop event before starting another delivery cycle, so
        the current cycle is allowed to finish; one that outlives ``timeout``
        leaves the thread alive and returns False instead of pretending it
        drained.
        """
        self._stop_event.set()
        self._is_running = False
        thread = self._thread
        if thread is None:
            return True
        if threading.current_thread() is thread:
            logger.warning(
                "Webhook delivery stop called from its own worker thread; not joining itself"
            )
            return False
        thread.join(timeout)
        if thread.is_alive():
            logger.warning(
                f"Webhook delivery worker still running after {timeout:g}s; "
                "shutdown continues without a full drain"
            )
            return False
        self._thread = None
        return True
