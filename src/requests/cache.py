"""
requests.cache
~~~~~~~~~~~~~~

A pluggable local revalidation layer for Requests.

This module provides :class:`CacheAdapter`, a transport adapter that adds
HTTP caching semantics (variant selection by URL + ``Vary``, freshness
checks, and conditional revalidation) on top of any other transport
adapter, and :class:`DictCache`, a simple in-memory cache store. The store
is pluggable: pass any object implementing the :class:`BaseCache`
interface to ``CacheAdapter(cache=...)``.
"""

from __future__ import annotations

import threading
import time
from email.utils import parsedate_to_datetime

from .adapters import BaseAdapter, HTTPAdapter
from .models import PreparedRequest, Response
from .structures import CaseInsensitiveDict
from .utils import get_encoding_from_headers

#: Headers that only apply to a single transport-level connection and must
#: never be stored in, or replayed from, a cache entry.
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

#: Headers describing the (already decoded) cached body. They are dropped
#: when an entry is stored and recomputed when a response is replayed.
_CONTENT_HEADERS = frozenset({"content-encoding", "content-length"})

#: Status codes whose responses may be stored by default (RFC 9111
#: heuristically cacheable codes plus common explicit-freshness ones).
DEFAULT_CACHEABLE_STATUSES = frozenset(
    {200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501}
)


def _parse_cache_control(value: str | None) -> dict[str, str | None]:
    directives: dict[str, str | None] = {}
    if not value:
        return directives
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            name, _, val = part.partition("=")
            directives[name.strip().lower()] = val.strip().strip('\"')
        else:
            directives[part.lower()] = None
    return directives


def _norm_header(value: str | None) -> str | None:
    if value is None:
        return None
    return " ".join(value.split()).lower()


class CacheEntry:
    """A single stored response variant."""

    def __init__(
        self,
        status_code: int,
        reason: str | None,
        headers: CaseInsensitiveDict[str],
        body: bytes,
        vary: tuple[str, ...],
        vary_request_headers: dict[str, str | None],
        stored_at: float | None = None,
    ) -> None:
        self.status_code = status_code
        self.reason = reason
        self.headers = headers
        self.body = body
        self.vary = vary
        self.vary_request_headers = vary_request_headers
        self.stored_at = time.time() if stored_at is None else stored_at

    def matches(self, request: PreparedRequest) -> bool:
        """Whether this variant may serve ``request`` per its ``Vary``."""
        for name in self.vary:
            stored = self.vary_request_headers.get(name)
            current = _norm_header(request.headers.get(name))
            if stored != current:
                return False
        return True

    def is_fresh(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        directives = _parse_cache_control(self.headers.get("Cache-Control"))
        if "no-cache" in directives or "no-store" in directives:
            return False
        max_age = directives.get("max-age")
        if max_age is not None:
            try:
                return self.stored_at + int(max_age) > now
            except ValueError:
                return False
        expires = self.headers.get("Expires")
        if expires:
            try:
                return parsedate_to_datetime(expires).timestamp() > now
            except (TypeError, ValueError):
                return False
        return False


class BaseCache:
    """Interface for pluggable cache stores used by :class:`CacheAdapter`."""

    def get(self, url: str) -> list[CacheEntry]:
        """Return all stored variants for ``url`` (may be empty)."""
        raise NotImplementedError

    def set(self, url: str, entry: CacheEntry) -> None:
        """Store ``entry`` under ``url``, replacing any identical variant."""
        raise NotImplementedError

    def delete(self, url: str, entry: CacheEntry) -> None:
        """Remove ``entry`` from the variants stored under ``url``."""
        raise NotImplementedError

    def clear(self) -> None:
        raise NotImplementedError


class DictCache(BaseCache):
    """Thread-safe in-memory cache store keyed by URL."""

    def __init__(self) -> None:
        self._entries: dict[str, list[CacheEntry]] = {}
        self._lock = threading.Lock()

    def get(self, url: str) -> list[CacheEntry]:
        with self._lock:
            return list(self._entries.get(url, ()))

    def set(self, url: str, entry: CacheEntry) -> None:
        with self._lock:
            variants = self._entries.setdefault(url, [])
            for i, existing in enumerate(variants):
                if (
                    existing.vary == entry.vary
                    and existing.vary_request_headers == entry.vary_request_headers
                ):
                    variants[i] = entry
                    return
            variants.append(entry)

    def delete(self, url: str, entry: CacheEntry) -> None:
        with self._lock:
            variants = self._entries.get(url)
            if not variants:
                return
            self._entries[url] = [e for e in variants if e is not entry]
            if not self._entries[url]:
                del self._entries[url]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


class CacheAdapter(BaseAdapter):
    """Transport adapter adding a pluggable local revalidation layer.

    Wraps another transport adapter (HTTPAdapter by default) and serves
    cacheable responses from ``cache`` when fresh, or revalidates them
    with conditional requests (``If-None-Match`` / ``If-Modified-Since``)
    when stale. A ``304 Not Modified`` response is unfolded into a full
    response built from the stored body and the valid new headers.

    :param cache: The cache store to use; any :class:`BaseCache`
        implementation. Defaults to a new :class:`DictCache`.
    :param adapter: The wrapped adapter used for network I/O.
    :param cacheable_methods: HTTP methods eligible for caching.
    :param cacheable_statuses: Response status codes eligible for caching.
    """

    def __init__(
        self,
        cache: BaseCache | None = None,
        adapter: BaseAdapter | None = None,
        cacheable_methods: tuple[str, ...] = ("GET",),
        cacheable_statuses: frozenset[int] = DEFAULT_CACHEABLE_STATUSES,
    ) -> None:
        super().__init__()
        self.cache = cache if cache is not None else DictCache()
        self.adapter = adapter if adapter is not None else HTTPAdapter()
        self.cacheable_methods = frozenset(m.upper() for m in cacheable_methods)
        self.cacheable_statuses = cacheable_statuses

    def send(
        self,
        request: PreparedRequest,
        stream: bool = False,
        timeout=None,
        verify=True,
        cert=None,
        proxies=None,
    ) -> Response:
        kwargs = {
            "stream": stream,
            "timeout": timeout,
            "verify": verify,
            "cert": cert,
            "proxies": proxies,
        }
        if request.method not in self.cacheable_methods or request.url is None:
            return self.adapter.send(request, **kwargs)

        url = request.url
        request_cc = _parse_cache_control(request.headers.get("Cache-Control"))
        must_revalidate = "no-cache" in request_cc

        entry = self._select(url, request)
        if entry is not None:
            if entry.is_fresh() and not must_revalidate:
                return self._build_response(entry, request)
            conditional = self._conditional_request(request, entry)
            if conditional is not None:
                response = self.adapter.send(conditional, **kwargs)
                if response.status_code == 304:
                    # Drain the (empty) 304 body, then unfold the entry.
                    response.content
                    response.close()
                    self._update_entry(entry, response)
                    self.cache.set(url, entry)
                    return self._build_response(entry, request)
                self._maybe_store(url, request, response, stream)
                return response

        response = self.adapter.send(request, **kwargs)
        self._maybe_store(url, request, response, stream)
        return response

    def close(self) -> None:
        self.adapter.close()

    def _select(self, url: str, request: PreparedRequest) -> CacheEntry | None:
        """Pick the stored variant matching both the URL and ``Vary``."""
        for entry in self.cache.get(url):
            if entry.matches(request):
                return entry
        return None

    def _conditional_request(
        self, request: PreparedRequest, entry: CacheEntry
    ) -> PreparedRequest | None:
        etag = entry.headers.get("ETag")
        last_modified = entry.headers.get("Last-Modified")
        if etag is None and last_modified is None:
            return None
        conditional = request.copy()
        if etag is not None:
            conditional.headers["If-None-Match"] = etag
        if last_modified is not None:
            conditional.headers["If-Modified-Since"] = last_modified
        return conditional

    def _maybe_store(
        self,
        url: str,
        request: PreparedRequest,
        response: Response,
        stream: bool,
    ) -> None:
        if stream:
            # The body is consumed lazily by the caller, so it cannot be
            # verified and stored here.
            return
        if response.status_code not in self.cacheable_statuses:
            return
        response_cc = _parse_cache_control(response.headers.get("Cache-Control"))
        request_cc = _parse_cache_control(request.headers.get("Cache-Control"))
        if "no-store" in response_cc or "no-store" in request_cc:
            return
        vary = tuple(
            name.strip().lower()
            for name in response.headers.get("Vary", "").split(",")
            if name.strip()
        )
        if "*" in vary:
            return
        try:
            body = response.content
        except Exception:
            # An object whose stream read failed must never become a
            # cache entry.
            response.close()
            raise
        headers = CaseInsensitiveDict(
            (name, value)
            for name, value in response.headers.items()
            if name.lower() not in HOP_BY_HOP_HEADERS
            and name.lower() not in _CONTENT_HEADERS
        )
        entry = CacheEntry(
            status_code=response.status_code,
            reason=response.reason,
            headers=headers,
            body=body,
            vary=vary,
            vary_request_headers={
                name: _norm_header(request.headers.get(name)) for name in vary
            },
        )
        self.cache.set(url, entry)

    def _update_entry(self, entry: CacheEntry, response: Response) -> None:
        """Apply valid headers from a 304 response to a stored entry."""
        connection_tokens = {
            token.strip().lower()
            for token in response.headers.get("Connection", "").split(",")
            if token.strip()
        }
        for name, value in response.headers.items():
            lowered = name.lower()
            if lowered in HOP_BY_HOP_HEADERS or lowered in connection_tokens:
                continue
            if lowered in _CONTENT_HEADERS:
                # The 304 carries no body; the stored body's metadata wins.
                continue
            entry.headers[name] = value
        entry.stored_at = time.time()

    def _build_response(self, entry: CacheEntry, request: PreparedRequest) -> Response:
        response = Response()
        response.status_code = entry.status_code
        response.reason = entry.reason
        response.headers = CaseInsensitiveDict(entry.headers)
        response.headers["Content-Length"] = str(len(entry.body))
        response.url = request.url
        response.request = request
        response.encoding = get_encoding_from_headers(response.headers)
        response._content = entry.body
        response._content_consumed = True
        response.from_cache = True  # type: ignore[attr-defined]
        return response
