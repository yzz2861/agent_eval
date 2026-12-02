from __future__ import annotations

import inspect
import re
from collections.abc import Awaitable, Callable, Iterable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from email.utils import parsedate
from types import TracebackType
from typing import Any, TypeAlias

import anyio

from starlette.datastructures import MutableHeaders
from starlette.types import Message, Scope

RESPONSE_COMMIT_SCOPE_KEY = "starlette.response_commit"

_SCOPE_KEYS = (RESPONSE_COMMIT_SCOPE_KEY, "response_commit", "starlette.response.commit")
_ETAG_RE = re.compile(r'^(?P<weak>W/)?"(?P<opaque>.*)"$')
_NOT_MODIFIED_HEADERS = frozenset(
    (
        "cache-control",
        "content-language",
        "content-location",
        "date",
        "etag",
        "expires",
        "last-modified",
        "vary",
    )
)


@dataclass(frozen=True)
class ResponseMetadata:
    etag: str | None = None
    stable: bool | None = None
    vary: tuple[str, ...] = field(default_factory=tuple)
    headers: Mapping[str, str] = field(default_factory=dict)


ResponseTransform: TypeAlias = Callable[..., ResponseMetadata | Mapping[str, str] | str | None | Awaitable[Any]]


def derive_variant_etag(etag: str, *parts: str) -> str:
    """Return a stable entity tag for a transformed representation.

    The source tag is used as the identity of the underlying resource and the
    supplied parts describe the representation (for example ``gzip``).  This
    keeps validators distinct without requiring the transformed body to be
    buffered before the response can start.
    """
    match = _ETAG_RE.match(etag.strip())
    if match is None:
        return etag
    suffix = "-".join(part.strip() for part in parts if part.strip())
    if not suffix:
        return etag
    weak = match.group("weak") or ""
    return f'{weak}"{match.group("opaque")}-{suffix}"'


variant_etag = derive_variant_etag


def _split_etags(value: str) -> list[str]:
    tags: list[str] = []
    current: list[str] = []
    quoted = False
    for char in value:
        if char == '"':
            quoted = not quoted
        if char == "," and not quoted:
            tag = "".join(current).strip()
            if tag:
                tags.append(tag)
            current.clear()
        else:
            current.append(char)
    tag = "".join(current).strip()
    if tag:
        tags.append(tag)
    return tags


def _opaque_etag(etag: str) -> str:
    etag = etag.strip()
    return etag[2:] if etag.startswith("W/") else etag


def _etag_matches(if_none_match: str, etag: str) -> bool:
    candidates = _split_etags(if_none_match)
    if "*" in candidates:
        return True
    opaque = _opaque_etag(etag)
    return any(_opaque_etag(candidate) == opaque for candidate in candidates)


def _not_modified_headers(headers: MutableHeaders) -> list[tuple[bytes, bytes]]:
    return [(key, value) for key, value in headers.raw if key.decode("latin-1").lower() in _NOT_MODIFIED_HEADERS]


class _Deferral(AbstractContextManager[None]):
    def __init__(self, commit: ResponseCommit) -> None:
        self.commit = commit

    def __enter__(self) -> None:
        self.commit._defer_depth += 1

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.commit._defer_depth -= 1


class ResponseCommit:
    """The single commit point for an HTTP response.

    Transform layers register here while a response is being produced.  The
    registered callbacks run once, in registration order, immediately before
    the first ``http.response.start`` message is allowed to leave the server.
    Conditional matching happens after those callbacks, so it can only use the
    final representation's validator and ``Vary`` value.
    """

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self.message: Message | None = None
        self.not_modified = False
        self.body_finished = False
        self._transforms: list[ResponseTransform] = []
        self._closers: list[Callable[[], Any]] = []
        self._vary: list[str] = []
        self._etag: str | None = None
        self._etag_stable: bool | None = None
        self._defer_depth = 0
        self._committed = False

    @property
    def committed(self) -> bool:
        return self._committed

    @property
    def deferred(self) -> bool:
        return self._defer_depth > 0

    @property
    def etag(self) -> str | None:
        if self._etag is not None:
            return self._etag
        if self.message is not None:
            headers = MutableHeaders(raw=self.message.get("headers", []))
            return headers.get("etag")
        return None

    @property
    def vary(self) -> str:
        if self.message is not None:
            headers = MutableHeaders(raw=self.message.get("headers", []))
            return ", ".join(headers.getlist("vary"))
        return ", ".join(self._vary)

    def defer(self) -> _Deferral:
        """Keep the response uncommitted until this layer is ready."""
        return _Deferral(self)

    def register(self, transform: ResponseTransform) -> ResponseTransform:
        """Register a transform callback and return it, so it can decorate."""
        if self._committed:
            raise RuntimeError("Cannot register a response transform after the response has been committed.")
        self._transforms.append(transform)
        return transform

    add_transform = register
    register_transform = register

    def transform(self, transform: ResponseTransform) -> ResponseTransform:
        return self.register(transform)

    def set_etag(self, etag: str | None, *, stable: bool | None = None) -> None:
        """Set the final validator, or mark the current validator unstable."""
        self._etag = etag
        if stable is not None:
            self._etag_stable = stable
        elif etag is not None:
            self._etag_stable = True

    def add_vary(self, *values: str) -> None:
        for value in values:
            for item in value.split(","):
                item = item.strip()
                if item and item.lower() not in {existing.lower() for existing in self._vary}:
                    self._vary.append(item)

    add_vary_header = add_vary
    set_vary = add_vary
    set_vary_header = add_vary

    def add_closer(self, closer: Callable[[], Any]) -> None:
        self._closers.append(closer)

    async def aclose(self) -> None:
        """Close transformations in the reverse order in which they wrapped the body."""
        while self._closers:
            closer = self._closers.pop()
            result = closer()
            if inspect.isawaitable(result):
                await result

    async def prepare_start(self, message: Message) -> Message:
        """Return the message a non-deferring response should send."""
        if self.deferred:
            return message
        return await self.commit(message)

    async def commit(self, message: Message) -> Message:
        """Finalize headers and apply conditional request semantics once."""
        if self._committed:
            assert self.message is not None
            return self.message

        self.message = message
        headers = MutableHeaders(raw=list(message.get("headers", [])))
        if self._etag is not None and "etag" not in headers:
            headers["etag"] = self._etag
        for transform in self._transforms:
            await self._apply_transform(transform, headers, message)

        for value in self._vary:
            existing = {item.strip().lower() for header in headers.getlist("vary") for item in header.split(",")}
            if value.lower() not in existing:
                headers.add_vary_header(value)
        etag = headers.get("etag")
        stable = bool(etag) if self._etag_stable is None else self._etag_stable
        status_code = message["status"]
        if self._is_conditional(etag, stable, headers):
            status_code = 304
            headers_raw = _not_modified_headers(headers)
            self.not_modified = True
        else:
            headers_raw = headers.raw

        self.message = {**message, "status": status_code, "headers": headers_raw}
        self._committed = True
        return self.message

    finalize = commit

    def _is_conditional(self, etag: str | None, stable: bool, headers: MutableHeaders) -> bool:
        if self.scope.get("type") != "http":
            return False
        if self.scope.get("method", "GET").upper() not in ("GET", "HEAD"):
            return False
        if self.message is None or self.message["status"] not in (200, 206):
            return False

        request_headers = {
            key.decode("latin-1").lower(): value.decode("latin-1") for key, value in self.scope.get("headers", [])
        }
        if_none_match = request_headers.get("if-none-match")
        if if_none_match is not None:
            if not stable or etag is None:
                return False
            return _etag_matches(if_none_match, etag)

        if_modified_since = request_headers.get("if-modified-since")
        if if_modified_since is None:
            return False
        last_modified = headers.get("last-modified")
        if last_modified is None:
            return False
        try:
            request_time = parsedate(if_modified_since)
            response_time = parsedate(last_modified)
        except (TypeError, ValueError):
            return False
        return request_time is not None and response_time is not None and request_time >= response_time

    async def _apply_transform(self, transform: ResponseTransform, headers: MutableHeaders, message: Message) -> None:
        parameters: Iterable[inspect.Parameter]
        try:
            parameters = inspect.signature(transform).parameters.values()
        except (TypeError, ValueError):  # pragma: no cover - builtins and C callables
            parameters = ()
        positional = [
            parameter
            for parameter in parameters
            if parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(parameter.kind is parameter.VAR_POSITIONAL for parameter in parameters)
        if has_varargs or len(positional) >= 3:
            result = transform(self, headers, message)
        elif len(positional) == 2:
            result = transform(headers, message)
        elif len(positional) == 1:
            if positional[0].name in {"message", "response_start", "start", "start_message"}:
                result = transform(message)
            else:
                result = transform(headers)
        else:
            result = transform()
        if inspect.isawaitable(result):
            result = await result

        if isinstance(result, ResponseMetadata):
            if result.etag is not None:
                self.set_etag(result.etag, stable=result.stable)
                headers["etag"] = result.etag
            elif result.stable is False:
                self.set_etag(None, stable=False)
            self.add_vary(*result.vary)
            headers.update(result.headers)
        elif isinstance(result, Mapping):
            headers.update(result)
        elif isinstance(result, str):
            self.set_etag(result)
            headers["etag"] = result


def get_response_commit(scope: Scope) -> ResponseCommit:
    """Return the response commit channel attached to ``scope``."""
    for key in _SCOPE_KEYS:
        commit = scope.get(key)
        if isinstance(commit, ResponseCommit):
            return commit
    commit = ResponseCommit(scope)
    for key in _SCOPE_KEYS:
        scope[key] = commit
    return commit


def register_response_transform(scope: Scope, transform: ResponseTransform) -> ResponseTransform:
    """Register a transform on the response commit channel for ``scope``."""
    return get_response_commit(scope).register(transform)


get_commit_channel = get_response_commit


async def close_async_iterator(iterator: Any) -> None:
    """Close the iterator that ``async for`` actually used."""
    aclose = getattr(iterator, "aclose", None)
    if aclose is not None:
        with anyio.CancelScope(shield=True):
            await aclose()


ResponseCommitChannel = ResponseCommit
CommitChannel = ResponseCommit
