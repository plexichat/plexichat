"""
External URL proxy for fetching, caching, and serving external content.
"""

import hashlib
import os
import time
import io
import ipaddress
import importlib
import threading
from collections import OrderedDict
from typing import Any, Optional, Tuple, BinaryIO, Iterator
from urllib.parse import urlparse

try:
    requests = importlib.import_module("requests")
except Exception:
    requests = None

try:
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import ClosedPoolError, EmptyPoolError
except Exception:
    HTTPConnectionPool = None
    HTTPSConnectionPool = None
    ClosedPoolError = None
    EmptyPoolError = None

import utils.logger as logger
from src.utils.security import URLValidator, bracket_ip_literal

from ..models import ProxiedContent
from ..exceptions import (
    ProxyError,
    ProxyFetchError,
    ProxyCacheError,
    StorageReadError,
)
from .._proxy_cache import ProxyContentCache

# A pooled origin can be evicted (and its pool closed) by another thread
# between checkout and use. No request has been sent at that point, so the
# fetch retries once on the fresh pool instead of failing on the race.
_RETRYABLE_POOL_ERRORS = (ClosedPoolError,) if ClosedPoolError is not None else ()

# A request blocked waiting for a connection slot wakes with EmptyPoolError
# after ``pool_timeout``. That is a genuine timeout when the pool is still
# open (fan-out saturated the per-origin cap), but when the pool was evicted
# and closed while the request waited, it can never hand out a connection and
# the fetch should retry on the fresh pool instead.
_EMPTY_POOL_ERRORS = (EmptyPoolError,) if EmptyPoolError is not None else ()


class ResponseStreamWrapper(io.RawIOBase):
    """
    Wrapper for urllib3 response stream that tracks size and calculates hash
    while reading, preventing large files from being fully loaded into memory.
    """

    def __init__(
        self, response_iterator: Iterator[bytes], max_size: int, initial: bytes = b""
    ):
        # Take ownership of the upstream body before the size check: if the
        # sniffed prefix alone is over the cap, __init__ raises and the
        # object is collected, and close() must still be able to release the
        # response instead of failing on a missing attribute.
        self._iterator = iter(response_iterator)
        if len(initial) > max_size:
            raise ValueError(f"Content exceeds maximum size of {max_size} bytes")
        self._max_size = max_size
        self._bytes_read = len(initial)
        self._hash = hashlib.sha256()
        self._hash.update(initial)
        self._buffer = initial
        # Upstream response metadata used solely to honour Cache-Control when
        # the caller decides whether to retain the bytes in the in-process
        # content cache. Populated by ``ExternalProxy._fetch_url``.
        self.cache_control: str = ""
        self.etag: str = ""

    def read(self, size: int = -1) -> bytes:
        if size == -1:
            # Not recommended for large streams, but implemented for completeness
            chunks = []
            while True:
                chunk = self.read(8192)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)

        # Accumulate chunks locally and join once.  Repeated
        # ``self._buffer += chunk`` is quadratic in CPython: the attribute
        # target keeps a live reference, so every append reallocates and
        # copies the whole buffer.  ``finally`` keeps the pre-error buffer
        # state identical to the old incremental concatenation.
        chunks = []
        buffered_len = len(self._buffer)
        try:
            while buffered_len < size:
                try:
                    chunk = next(self._iterator)
                    if not chunk:
                        break

                    self._bytes_read += len(chunk)
                    if self._bytes_read > self._max_size:
                        raise ValueError(
                            f"Content exceeds maximum size of {self._max_size} bytes"
                        )

                    self._hash.update(chunk)
                    chunks.append(chunk)
                    buffered_len += len(chunk)
                except StopIteration:
                    break
        finally:
            if chunks:
                chunks.insert(0, self._buffer)
                self._buffer = b"".join(chunks)

        res = self._buffer[:size]
        self._buffer = self._buffer[size:]
        return res

    def readable(self) -> bool:
        return True

    def close(self) -> None:
        """Close the upstream response stream, then this adapter.

        ``io.RawIOBase.close`` only flips the closed flag.  The wrapped
        urllib3 body iterator is a generator whose frame owns the
        ``HTTPResponse``, so closing it releases the connection instead of
        stranding it until garbage collection when a fetch is abandoned
        early -- a body that trips the size cap, a storage write failure, or
        a caller that stops reading.
        """
        if not self.closed:
            try:
                close = getattr(self._iterator, "close", None)
                if callable(close):
                    close()
            finally:
                super().close()

    @property
    def bytes_read(self) -> int:
        return self._bytes_read

    @property
    def hex_digest(self) -> str:
        return self._hash.hexdigest()


class ExternalProxy:
    """External URL proxy with caching."""

    ALLOWED_SCHEMES = {"http", "https"}

    DEFAULT_ALLOWED_TYPES = {
        "image/jpeg",
        "image/png",
        "image/gif",
        "image/webp",
    }

    # SECURITY: image/svg+xml is deliberately NOT in DEFAULT_ALLOWED_TYPES.
    # SVG can carry embedded scripts; when a proxied SVG is opened directly
    # in a browser (not via <img>) those scripts execute.

    # Magic bytes used to verify that the streamed content matches the
    # declared Content-Type (and to sniff SVG masquerading as a raster
    # image). Content whose bytes contradict the declared type is rejected
    # before it is cached.
    IMAGE_MAGIC_BYTES = {
        "image/jpeg": (b"\xff\xd8\xff",),
        "image/png": (b"\x89PNG\r\n\x1a\n",),
        "image/gif": (b"GIF87a", b"GIF89a"),
        "image/webp": (b"RIFF",),  # full check: RIFF....WEBP
    }

    SVG_SNIFF_PREFIXES = (b"<svg", b"<?xml", b"<!doctype")

    # SECURITY: number of leading bytes accumulated for content sniffing.
    # Must be large enough that leading-whitespace/BOM padding cannot push
    # a "<svg"/"<?xml"/"<!doctype" marker out of the inspected window
    # (fail-closed: padded SVG polyglots are still rejected).
    SNIFF_WINDOW_SIZE = 4096

    MAX_CONTENT_SIZE = 10 * 1024 * 1024

    # Connection reuse: one urllib3 pool per pinned origin, bounded so a
    # spray of distinct origins cannot retain sockets forever. ``maxsize``
    # bounds concurrent checked-out connections per origin; the old code
    # built a one-connection pool per request, so every fetch repeated the
    # TCP + TLS handshake and warm connections were never reused.
    MAX_POOLED_ORIGINS = 64
    # Room for a page's concurrent fan-out to one CDN origin; the old
    # one-connection pool serialized everything. A request that cannot get a
    # connection waits at most the request timeout (see ``pool_timeout``).
    MAX_CONNECTIONS_PER_POOL = 32

    def __init__(
        self,
        storage_backend,
        db,
        cache_path: str = "proxy_cache",
        cache_ttl: int = 86400,
        max_size: Optional[int] = None,
        allowed_types: Optional[set] = None,
        user_agent: str = "Plexichat/1.0",
        timeout: int = 30,
        buffer_size: int = 65536,
        memory_cache_size: int = 256,
        memory_cache_max_bytes: int = 32 * 1024 * 1024,
    ):
        """
        Initialize external proxy.

        Args:
            storage_backend: Storage backend for cached content
            db: Database instance
            cache_path: Path prefix for cached files
            cache_ttl: Cache time-to-live in seconds
            max_size: Maximum content size to fetch
            allowed_types: Allowed content types
            user_agent: User agent for requests
            timeout: Request timeout in seconds
            buffer_size: Buffer size for streaming
            memory_cache_size: Max entries in the in-process content cache
            memory_cache_max_bytes: Max total bytes retained in that cache
        """
        self._storage = storage_backend
        self._db = db
        self._cache_path = cache_path.strip("/")
        self._cache_ttl = cache_ttl
        self._max_size = max_size or self.MAX_CONTENT_SIZE
        self._allowed_types = allowed_types or self.DEFAULT_ALLOWED_TYPES
        self._user_agent = user_agent
        self._timeout = timeout
        self._buffer_size = buffer_size
        self._url_validator = URLValidator()

        # In-process bounded TTL cache of fully-validated content. This is the
        # hot path for repeated proxy requests: it avoids a second DNS lookup
        # and outbound fetch while keeping every security check on the miss
        # path (see ``get_content``). Both an entry cap and a byte cap apply.
        self._content_cache = ProxyContentCache(
            maxsize=memory_cache_size,
            max_bytes=memory_cache_max_bytes,
            ttl_seconds=cache_ttl,
        )

        if requests is None:
            raise ProxyError(
                "requests is required for proxy. Install with: pip install requests"
            )
        self._requests = requests

    def _assert_safe_url_structure(self, url: str) -> None:
        """Cheap, network-free SSRF gate re-run on *every* request.

        This mirrors the non-DNS portion of ``URLValidator`` (scheme, backslash
        authority, forbidden host literals, private/reserved IP literals,
        ``.local``/``.internal`` suffixes) so cache hits still pass an SSRF
        check. It performs no DNS resolution, so a cache hit does
        not pay the tens-of-milliseconds lookup that dominated proxy latency.
        The full validation — including DNS resolution to a pinned connect IP
        and the private/reserved-IP check — always runs on a cache miss before
        any outbound fetch.
        """
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in self.ALLOWED_SCHEMES:
            raise ProxyFetchError(f"Scheme {scheme} not allowed", url)

        # Mirror the non-DNS portion of ``URLValidator.validate_url_for_request``
        # exactly. A backslash in the authority is a parser differential: the
        # validator rejects it on a miss, but this gate is the *only* check that
        # runs on an in-process cache hit, so it must reject it too rather than
        # letting a cache entry ever be served for such a URL.
        if "\\" in (parsed.netloc or ""):
            raise ProxyFetchError("URL authority contains a backslash", url)

        hostname = parsed.hostname
        if not hostname:
            raise ProxyFetchError("Invalid URL: missing hostname", url)

        hostname_lower = hostname.lower()
        # Loopback literals are allowed only under the self-test env flag,
        # exactly as in URLValidator.validate_url_for_request.
        selftest_loopback = os.getenv("PLEXICHAT_SELF_TEST") is not None and (
            hostname_lower in ("127.0.0.1", "localhost", "::1")
        )
        if not selftest_loopback:
            blocked = getattr(
                self._url_validator, "_blocked_hosts", URLValidator.BLOCKED_HOSTS
            )
            if hostname_lower in blocked:
                raise ProxyFetchError(f"Access to {hostname} is forbidden", url)
            if hostname_lower.endswith(".local") or hostname_lower.endswith(
                ".internal"
            ):
                raise ProxyFetchError(
                    f"Access to internal host {hostname} is forbidden", url
                )
            # A literal IP needs no DNS resolution, so the full validator's
            # private/reserved-IP check is the only thing that keeps it from
            # reaching the cache. Apply that same check here so a cache hit can
            # never serve a URL naming a private/link-local address.
            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                pass  # Ordinary hostname: resolved IPs are checked on a miss.
            else:
                if self._url_validator.is_private_ip(hostname):
                    raise ProxyFetchError(
                        f"Access to address {hostname} is forbidden", url
                    )

    @staticmethod
    def _memory_cache_policy(cache_control: str) -> Tuple[bool, Optional[int]]:
        """Return ``(cacheable, ttl_override)`` from an upstream Cache-Control.

        ``no-store``, ``private`` and ``no-cache`` responses are not retained in
        the in-process cache. A smaller positive ``max-age`` shortens the TTL.
        """
        directives = [
            part.strip().lower()
            for part in (cache_control or "").split(",")
            if part.strip()
        ]
        for directive in ("no-store", "private", "no-cache"):
            if directive in directives:
                return False, None
        for directive in directives:
            if directive.startswith("max-age="):
                try:
                    return True, max(0, int(directive.split("=", 1)[1]))
                except ValueError:
                    pass
        return True, None

    def fetch(self, url: str, force_refresh: bool = False) -> ProxiedContent:
        """
        Fetch and cache external URL.

        Args:
            url: URL to fetch
            force_refresh: Force refresh even if cached

        Returns:
            ProxiedContent object
        """
        # SSRF Protection: Validate URL and resolve to IP to prevent DNS rebinding
        try:
            hostname, resolved_ip = self._url_validator.validate_url_for_request(url)
        except ValueError as e:
            raise ProxyFetchError(str(e), url)

        return self._fetch_validated(url, hostname, resolved_ip, force_refresh)

    def _fetch_validated(
        self,
        url: str,
        hostname: str,
        resolved_ip: str,
        force_refresh: bool = False,
    ) -> ProxiedContent:
        """Fetch using a destination already validated by ``fetch``/``get_content``."""
        if not force_refresh:
            cached = self._get_cached(url)
            if cached:
                self._update_access(cached.id)
                return cached

        content_type, stream_wrapper = self._fetch_url(url, hostname, resolved_ip)

        return self._cache_content(url, content_type, stream_wrapper)

    def get_content(self, url: str) -> Tuple[bytes, str]:
        """
        Get content for URL (from the in-process cache, DB cache, or fetch).

        The cheap structural SSRF gate runs on every request. A hit on the
        in-process cache is served without DNS or outbound I/O; a miss runs the
        full SSRF/DNS validation before any fetch, so a forbidden URL can never
        enter (or be served from) the cache.

        Args:
            url: URL to get content for

        Returns:
            Tuple of (content bytes, content_type)
        """
        # SSRF gate (network-free) — always runs, including on cache hits.
        self._assert_safe_url_structure(url)

        cached = self._content_cache.get(url)
        if cached is not None:
            return cached

        # Full SSRF validation (DNS resolution + private/reserved-IP check)
        # happens only on a miss, before any outbound fetch.
        try:
            hostname, resolved_ip = self._url_validator.validate_url_for_request(url)
        except ValueError as e:
            raise ProxyFetchError(str(e), url)

        proxied = self._fetch_validated(url, hostname, resolved_ip)
        try:
            data = self._storage.retrieve(proxied.storage_path)
        except StorageReadError as exc:
            # The persistent cache is an optimisation, so a blob that can no
            # longer be read (for example an entry written before a system-key
            # rotation) is a miss, not a client error. Drop the unusable entry
            # and fetch the source again once.
            #
            # SECURITY: ``url`` is caller-supplied and routinely a signed URL
            # whose query string carries a bearer secret (``?sig=``,
            # ``?token=``, provider signature params). The route-level failure
            # handlers already redact it; this inner fallback used to write it
            # verbatim to the log sink (CWE-532). Keep scheme/host/path for
            # correlation and drop userinfo/query/fragment.
            from src.core.webhooks.url_safety import redact_url

            logger.warning(
                "proxy cache read failed for %s; evicting and refetching: %s",
                redact_url(url),
                exc,
            )
            self.invalidate(url)
            proxied = self._fetch_validated(
                url, hostname, resolved_ip, force_refresh=True
            )
            data = self._storage.retrieve(proxied.storage_path)

        # Only fully-validated, size-capped content reaches this point. Honour
        # the upstream Cache-Control policy and cache the final bytes so the
        # next request needs neither DNS nor a fetch.
        cacheable, policy_ttl = self._memory_cache_policy(proxied.cache_control)
        if cacheable:
            effective_ttl = policy_ttl
            # A persistent-cache hit carries only its remaining lifetime (the
            # upstream directives are not persisted in the DB schema). Never
            # retain it in memory past the authoritative DB expiry.
            if proxied.remaining_ttl is not None:
                remaining = max(0, int(proxied.remaining_ttl))
                effective_ttl = (
                    remaining
                    if effective_ttl is None
                    else min(effective_ttl, remaining)
                )
            self._content_cache.put(
                url,
                (data, proxied.content_type),
                size=len(data),
                ttl_seconds=effective_ttl,
            )
        return data, proxied.content_type

    def content_cache_stats(self) -> dict:
        """Snapshot of the in-process content cache counters (observability)."""
        return self._content_cache.stats()

    def get_content_stream(self, url: str) -> Tuple[BinaryIO, int, str]:
        """
        Get content stream for URL.

        Args:
            url: URL to get content for

        Returns:
            Tuple of (stream, size, content_type)
        """
        proxied = self.fetch(url)
        stream, size = self._storage.retrieve_stream(proxied.storage_path)
        return stream, size, proxied.content_type

    def is_cached(self, url: str) -> bool:
        """Check if URL is cached and valid."""
        cached = self._get_cached(url)
        return cached is not None

    def invalidate(self, url: str) -> bool:
        """
        Invalidate cached content for URL.

        Args:
            url: URL to invalidate

        Returns:
            True if invalidated
        """
        row = self._db.fetch_one(
            "SELECT * FROM media_proxy_cache WHERE source_url = ?", (url,)
        )

        if not row:
            return False

        try:
            self._storage.delete(row["storage_path"])
        except Exception as exc:
            # The metadata row is dropped below either way; an orphaned object
            # is reclaimed by the storage sweep, so log and keep going.
            logger.debug(f"proxy cache blob delete failed: {exc}")

        self._db.execute("DELETE FROM media_proxy_cache WHERE id = ?", (row["id"],))
        # Keep the in-process cache consistent with the persistent one.
        self._content_cache.pop(url)

        return True

    def _validate_url(self, url: str) -> Tuple[str, str]:
        """
        Validate URL for proxying.
        Internal method used by tests.
        """
        try:
            return self._url_validator.validate_url_for_request(url)
        except ValueError as e:
            raise ProxyFetchError(str(e), url)

    def cleanup_expired(self) -> int:
        """
        Remove expired cache entries.

        Returns:
            Number of entries removed

        Multi-node: every worker runs this sweep against the SAME shared
        table/storage, and ``_cache_content`` refreshes an existing row in
        place (same ``id``, deterministic ``storage_path`` derived from the
        URL, future ``expires_at``) when a sibling re-fetches a URL. The
        expired-row SELECT above is therefore only a hint: the delete must
        re-state ``expires_at < now`` so a row a sibling refreshed between
        the SELECT and the DELETE is never removed, and the blob must be
        unlinked only for a row this sweep actually deleted (and only when
        no live row references that path). The old unconditional
        blob-then-row delete wiped a sibling's just-refreshed cache entry.
        """
        now = int(time.time() * 1000)

        rows = self._db.fetch_all(
            "SELECT * FROM media_proxy_cache WHERE expires_at < ?", (now,)
        )

        count = 0
        for row in rows:
            cursor = self._db.execute(
                "DELETE FROM media_proxy_cache WHERE id = ? AND expires_at < ?",
                (row["id"], now),
            )
            rowcount = getattr(cursor, "rowcount", None)
            # Fail closed when the driver cannot report affected rows: an
            # unknown count is not proof this sweep won the row, so neither
            # count it nor unlink its blob (an orphaned blob is reclaimable,
            # a live sibling's blob is not).
            if (
                not isinstance(rowcount, int)
                or isinstance(rowcount, bool)
                or rowcount < 1
            ):
                continue
            count += 1

            # The storage path is deterministic per URL, so a sibling may
            # have cached the same URL again (new row, same path) after our
            # guarded delete won the stale row. Never unlink a blob a live
            # row still references.
            try:
                live = self._db.fetch_one(
                    "SELECT id FROM media_proxy_cache "
                    "WHERE storage_path = ? AND expires_at >= ?",
                    (row["storage_path"], now),
                )
            except Exception as exc:
                logger.debug(f"proxy cache live-reference check failed: {exc}")
                continue
            if live:
                continue
            try:
                self._storage.delete(row["storage_path"])
            except Exception as exc:
                logger.debug(f"proxy cache blob delete failed: {exc}")

        if count > 0:
            logger.debug(f"Cleaned up {count} expired proxy cache entries")

        return count

    def _get_cached(self, url: str) -> Optional[ProxiedContent]:
        """Get cached content if valid."""
        now = int(time.time() * 1000)

        row = self._db.fetch_one(
            "SELECT * FROM media_proxy_cache WHERE source_url = ? AND expires_at > ?",
            (url, now),
        )

        if not row:
            return None

        if not self._storage.exists(row["storage_path"]):
            self._db.execute("DELETE FROM media_proxy_cache WHERE id = ?", (row["id"],))
            return None

        return ProxiedContent(
            id=row["id"],
            source_url=row["source_url"],
            content_type=row["content_type"],
            size=row["size"],
            storage_path=row["storage_path"],
            cached_at=row["cached_at"],
            expires_at=row["expires_at"],
            last_accessed=row["last_accessed"],
            access_count=row["access_count"],
            checksum=row["checksum"],
            remaining_ttl=max(0, int((row["expires_at"] - now) / 1000)),
        )

    @staticmethod
    def _pool_key(
        scheme: str, hostname: str, resolved_ip: str, port: int
    ) -> Tuple[str, str, str, int]:
        """Key a pooled connection by the origin it actually connects to.

        The TLS hostname is part of the key: two names resolving to the same
        address must never share a pool, or one vhost's request could ride a
        warm TLS connection opened (and certificate-checked) for the other.
        """
        return (scheme, str(hostname or "").lower().rstrip("."), resolved_ip, port)

    def _connection_pool(
        self, scheme: str, hostname: str, resolved_ip: str, port: int, url: str
    ) -> Any:
        """Return the shared urllib3 pool for one pinned origin.

        The previous code constructed a fresh ``HTTP(S)ConnectionPool`` for
        every fetch with ``maxsize=1``: each external media request paid a
        new TCP + TLS handshake to a host it had just talked to, and the warm
        connection was thrown away. Pools are now reused per origin (the
        validated IP is the connect target; the hostname is part of the key
        for TLS), which keeps keep-alive effective across requests.

        ``headers``/``timeout`` stay per-request (passed to ``urlopen``) so a
        pooled connection carries no earlier request's Host header. Access is
        guarded because fetches run on multiple API worker threads; urllib3
        pools are themselves thread-safe once checked out.
        """
        pools = getattr(self, "_pools", None)
        if pools is None:
            pools = OrderedDict()
            self._pools = pools
        lock = getattr(self, "_pools_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._pools_lock = lock
        key = self._pool_key(scheme, hostname, resolved_ip, port)
        evicted = []
        with lock:
            pool = pools.get(key)
            if pool is not None:
                pools.move_to_end(key)
                return pool
            if scheme == "http":
                if HTTPConnectionPool is None:
                    raise ProxyFetchError("urllib3 is required for proxying", url)
                pool = HTTPConnectionPool(
                    resolved_ip,
                    port,
                    maxsize=self.MAX_CONNECTIONS_PER_POOL,
                    block=True,
                )
            elif scheme == "https":
                if HTTPSConnectionPool is None:
                    raise ProxyFetchError("urllib3 is required for proxying", url)
                pool = HTTPSConnectionPool(
                    resolved_ip,
                    port,
                    maxsize=self.MAX_CONNECTIONS_PER_POOL,
                    block=True,
                    cert_reqs="CERT_REQUIRED",
                    server_hostname=hostname,
                    assert_hostname=hostname,
                )
            else:
                raise ProxyFetchError(f"Unsupported scheme: {scheme}", url)
            pools[key] = pool
            while len(pools) > self.MAX_POOLED_ORIGINS:
                _old_key, old_pool = pools.popitem(last=False)
                evicted.append(old_pool)
        for old_pool in evicted:
            try:
                old_pool.close()
            except Exception as exc:  # best effort: eviction must not fail a fetch
                logger.debug(f"proxy pool close failed during eviction: {exc}")
        return pool

    def _fetch_url(
        self, url: str, hostname: str, resolved_ip: str
    ) -> Tuple[str, ResponseStreamWrapper]:
        """Fetch content from URL using safe IP.

        SECURITY: the connection is made to the ``resolved_ip`` (returned by
        the SSRF validator) so a DNS rebinding between validation and connect
        cannot redirect us to an internal host. The real ``hostname`` is
        carried in the ``Host`` header AND — for HTTPS — as the TLS
        ``server_hostname``/``assert_hostname`` so certificate verification
        and SNI still target the original host (verifying against the raw IP
        makes every HTTPS fetch fail). This mirrors what
        ``LinkPreviewService._fetch_with_redirects`` does with httpx's
        ``sni_hostname`` extension.
        """
        parsed = urlparse(url)
        try:
            port = parsed.port or (80 if parsed.scheme == "http" else 443)
        except ValueError as e:
            raise ProxyFetchError(f"Invalid port in URL: {e}", url)

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        # ``urlparse().hostname`` strips the brackets from an IPv6 literal,
        # so put them back: RFC 7230 requires the Host header to carry the
        # bracketed form, otherwise an IPv6-literal source URL produces an
        # ambiguous header that the origin cannot route.
        host_header = bracket_ip_literal(hostname)
        if (parsed.scheme == "http" and port != 80) or (
            parsed.scheme == "https" and port != 443
        ):
            host_header = f"{host_header}:{port}"

        headers = {
            "User-Agent": self._user_agent,
            "Host": host_header,
        }
        timeout = self._timeout

        # The urllib3 response owns the connection until its body is consumed
        # or closed. Every early exit below -- status/content-type rejection,
        # declared-size cap, sniff failure or a read timeout mid-body --
        # abandoned it to garbage collection, so the connection was not
        # released until GC. Track it and close it on any exit that does not
        # hand ownership to the ResponseStreamWrapper.
        response: Any = None
        try:
            for attempt in (1, 2):
                pool = self._connection_pool(
                    parsed.scheme, hostname, resolved_ip, port, url
                )
                try:
                    response = pool.urlopen(
                        "GET",
                        path,
                        headers=headers,
                        timeout=timeout,
                        # Never wait forever for a checked-out connection:
                        # under fan-out the pool can be exhausted, and the
                        # request deadline is the same budget the socket
                        # read gets.
                        pool_timeout=timeout,
                        retries=False,
                        redirect=False,
                        assert_same_host=False,
                        preload_content=False,
                        decode_content=True,
                    )
                    break
                except _RETRYABLE_POOL_ERRORS:
                    # The pool was evicted and closed between checkout and
                    # use; nothing was sent, so one retry on the fresh pool
                    # is safe.
                    if attempt == 2:
                        raise
                except _EMPTY_POOL_ERRORS:
                    # The pool was evicted and closed while this request
                    # waited for a connection slot; it can never hand one
                    # back, so retry on the fresh pool. A pool that is
                    # merely saturated is still open -- that wait is a real
                    # timeout and must propagate.
                    if attempt == 2 or getattr(pool, "pool", None) is not None:
                        raise

            status_code = getattr(response, "status", 200)
            try:
                status_code = int(status_code)
            except Exception:
                status_code = 200

            if 300 <= status_code < 400:
                raise ProxyFetchError(
                    f"Redirects are not allowed for security reasons (status {status_code})",
                    url,
                )
            if status_code != 200:
                raise ProxyFetchError(f"Unexpected status code: {status_code}", url)

            content_type = response.headers.get(
                "Content-Type", "application/octet-stream"
            )
            content_type = content_type.split(";")[0].strip().lower()

            if content_type not in self._allowed_types:
                raise ProxyFetchError(f"Content type not allowed: {content_type}", url)

            # Retain upstream cache metadata so the in-process cache can honour
            # Cache-Control (no-store/private/no-cache and max-age) on hits.
            cache_control = response.headers.get("Cache-Control", "") or ""
            etag = response.headers.get("ETag", "") or ""

            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    content_length = int(content_length)
                except ValueError:
                    content_length = None
                if content_length is not None and content_length > self._max_size:
                    raise ProxyFetchError(
                        f"Content too large: {content_length} bytes", url
                    )

            # Sniff the first bytes of the body and validate them against the
            # declared type BEFORE anything is streamed into the cache. This
            # rejects SVG (script-bearing) content even when served under a
            # raster Content-Type, and rejects content whose magic bytes
            # contradict the declared type.
            gen = response.stream(amt=self._buffer_size, decode_content=True)
            peek, gen = self._sniff_content(gen, content_type, url)

            # Create stream wrapper for memory-safe reading and hashing
            stream_wrapper = ResponseStreamWrapper(gen, self._max_size, initial=peek)
            stream_wrapper.cache_control = cache_control
            stream_wrapper.etag = etag

            # Ownership of the upstream body (and its connection) moved to
            # the wrapper: its close() releases them, so do not close here.
            response = None
            return content_type, stream_wrapper
        except ProxyFetchError:
            raise
        except Exception as e:
            raise ProxyFetchError(f"Failed to fetch URL: {e}", url)
        finally:
            if response is not None:
                # A close error must not mask the error that brought us here.
                try:
                    response.close()
                except Exception as close_error:
                    logger.debug(f"proxy response close failed: {close_error}")

    def _sniff_content(
        self, gen: Iterator[bytes], content_type: str, url: str
    ) -> Tuple[bytes, Iterator[bytes]]:
        """
        Read and validate the first bytes of a response stream.

        Returns:
            Tuple of (peek_bytes, remaining_stream_generator)

        Raises:
            ProxyFetchError: If the content looks like SVG or its magic bytes
                contradict the declared Content-Type.
        """
        peek = b""
        try:
            for chunk in gen:
                peek += chunk
                if len(peek) >= self.SNIFF_WINDOW_SIZE:
                    break
        except Exception as e:
            raise ProxyFetchError(f"Failed to read content: {e}", url)

        if not peek:
            return peek, gen

        # DEEP: inspect the whole sniff window, not just its first nine bytes.
        # The old ``stripped[:9]`` check only recognised a marker sitting at the
        # very start of the body, so a script-bearing SVG hidden behind any
        # other prefix (an XML comment, a DOCTYPE with attributes, whitespace
        # outside the small strip set, or — most importantly — valid raster
        # magic bytes followed by ``<svg onload=...>``) slipped past and was
        # cached and served. The upload boundary already rejects exactly those
        # polyglots via ``contains_active_markup``; a proxy must not be the
        # weaker boundary just because the bytes arrive over HTTP. Scanning the
        # already-bounded ``peek`` window keeps the check cheap and fail-closed.
        lowered = peek.lower()
        if any(prefix in lowered for prefix in self.SVG_SNIFF_PREFIXES):
            raise ProxyFetchError("SVG content is blocked (can contain scripts)", url)

        if content_type in self.IMAGE_MAGIC_BYTES:
            expected = self.IMAGE_MAGIC_BYTES[content_type]
            if content_type == "image/webp":
                if not (
                    peek.startswith(b"RIFF")
                    and len(peek) >= 12
                    and peek[8:12] == b"WEBP"
                ):
                    raise ProxyFetchError(
                        f"Content does not match declared type {content_type}", url
                    )
            elif not any(peek.startswith(magic) for magic in expected):
                raise ProxyFetchError(
                    f"Content does not match declared type {content_type}", url
                )

        return peek, gen

    def _cache_content(
        self, url: str, content_type: str, stream_wrapper: ResponseStreamWrapper
    ) -> ProxiedContent:
        """Cache fetched content from stream."""
        url_hash = hashlib.sha256(url.encode()).hexdigest()[:16]
        ext = self._get_extension(content_type)
        storage_path = f"{self._cache_path}/{url_hash[:2]}/{url_hash}{ext}"

        try:
            # store_stream will consume the wrapper, calculating hash and size
            self._storage.store_stream(stream_wrapper, storage_path, content_type, -1)
        except Exception as e:
            # SECURITY (fail-closed): a streaming failure part-way through
            # (e.g. the body exceeding the size cap) may leave a partial
            # object behind. Remove it best-effort so no attacker-controlled
            # truncated artifact lingers under the cache path.
            try:
                self._storage.delete(storage_path)
            except Exception as cleanup_error:
                # The ProxyCacheError below is the error the caller must see;
                # record the failed cleanup without masking it.
                logger.debug(
                    f"proxy cache cleanup failed for {storage_path!r}: {cleanup_error}"
                )
            raise ProxyCacheError(f"Failed to cache content: {e}", url)
        finally:
            # The wrapper owns the upstream response iterator.  Close it on
            # every exit path: a mid-body rejection (size cap) or a storage
            # failure must release the connection now, not at GC.  A close
            # error must not mask the error that brought us here.
            try:
                stream_wrapper.close()
            except Exception as close_error:
                logger.debug(f"proxy response stream close failed: {close_error}")

        checksum = stream_wrapper.hex_digest
        size = stream_wrapper.bytes_read
        now = int(time.time() * 1000)
        expires_at = now + (self._cache_ttl * 1000)

        existing = self._db.fetch_one(
            "SELECT id FROM media_proxy_cache WHERE source_url = ?", (url,)
        )

        if existing:
            self._db.execute(
                """UPDATE media_proxy_cache SET
                   content_type = ?, size = ?, storage_path = ?, checksum = ?,
                   cached_at = ?, expires_at = ?, last_accessed = ?, access_count = access_count + 1
                   WHERE id = ?""",
                (
                    content_type,
                    size,
                    storage_path,
                    checksum,
                    now,
                    expires_at,
                    now,
                    existing["id"],
                ),
            )
            cache_id = existing["id"]
        else:
            from src.utils.encryption import generate_snowflake_id

            cache_id = generate_snowflake_id()

            self._db.execute(
                """INSERT INTO media_proxy_cache
                   (id, source_url, content_type, size, storage_path, checksum,
                    cached_at, expires_at, last_accessed, access_count)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                (
                    cache_id,
                    url,
                    content_type,
                    size,
                    storage_path,
                    checksum,
                    now,
                    expires_at,
                    now,
                ),
            )

        return ProxiedContent(
            id=cache_id,
            source_url=url,
            content_type=content_type,
            size=size,
            storage_path=storage_path,
            cached_at=now,
            expires_at=expires_at,
            last_accessed=now,
            access_count=1,
            checksum=checksum,
            cache_control=getattr(stream_wrapper, "cache_control", "") or "",
            etag=getattr(stream_wrapper, "etag", "") or "",
        )

    def _update_access(self, cache_id: int):
        """Update access timestamp and count."""
        now = int(time.time() * 1000)
        self._db.execute(
            "UPDATE media_proxy_cache SET last_accessed = ?, access_count = access_count + 1 WHERE id = ?",
            (now, cache_id),
        )

    def _get_extension(self, content_type: str) -> str:
        """Get file extension for content type."""
        extensions = {
            "image/jpeg": ".jpg",
            "image/png": ".png",
            "image/gif": ".gif",
            "image/webp": ".webp",
            "image/svg+xml": ".svg",
        }
        return extensions.get(content_type, ".bin")
