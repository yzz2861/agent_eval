from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from starlette.applications import Starlette
from starlette.commit import derive_variant_etag, get_response_commit
from starlette.datastructures import Headers
from starlette.middleware import Middleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import PlainTextResponse, Response, StreamingResponse
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles
from starlette.testclient import TestClient
from starlette.types import ASGIApp, Message, Receive, Scope, Send


def _file_app(directory: Path, *, middleware: list[Middleware] | None = None) -> Starlette:
    return Starlette(
        routes=[Mount("/", app=StaticFiles(directory=directory))],
        middleware=middleware or [],
    )


def test_compressed_and_identity_representations_have_distinct_validators(tmp_path: Path) -> None:
    (tmp_path / "resource.txt").write_bytes(b"x" * 4000)
    client = TestClient(_file_app(tmp_path, middleware=[Middleware(GZipMiddleware)]))

    compressed = client.get("/resource.txt", headers={"accept-encoding": "gzip"})
    compressed_etag = compressed.headers["etag"]
    assert compressed.status_code == 200
    assert compressed.headers["content-encoding"] == "gzip"
    assert compressed.headers["vary"] == "Accept-Encoding"

    compressed_conditional = client.get(
        "/resource.txt", headers={"accept-encoding": "gzip", "if-none-match": compressed_etag}
    )
    assert compressed_conditional.status_code == 304
    assert compressed_conditional.content == b""
    assert compressed_conditional.headers["etag"] == compressed_etag
    assert compressed_conditional.headers["vary"] == "Accept-Encoding"
    assert "content-encoding" not in compressed_conditional.headers
    assert "content-length" not in compressed_conditional.headers

    identity = client.get("/resource.txt", headers={"accept-encoding": "identity"})
    identity_etag = identity.headers["etag"]
    assert identity.status_code == 200
    assert identity.content == b"x" * 4000
    assert "content-encoding" not in identity.headers
    assert identity_etag != compressed_etag
    assert identity.headers["vary"] == "Accept-Encoding"

    identity_conditional = client.get(
        "/resource.txt", headers={"accept-encoding": "identity", "if-none-match": identity_etag}
    )
    assert identity_conditional.status_code == 304
    assert identity_conditional.content == b""
    assert identity_conditional.headers["etag"] == identity_etag
    assert identity_conditional.headers["vary"] == "Accept-Encoding"
    assert "content-length" not in identity_conditional.headers


def test_validator_from_another_representation_does_not_match(tmp_path: Path) -> None:
    (tmp_path / "resource.txt").write_bytes(b"x" * 4000)
    client = TestClient(_file_app(tmp_path, middleware=[Middleware(GZipMiddleware)]))

    gzip_etag = client.get("/resource.txt", headers={"accept-encoding": "gzip"}).headers["etag"]
    identity_etag = client.get("/resource.txt", headers={"accept-encoding": "identity"}).headers["etag"]

    assert (
        client.get("/resource.txt", headers={"accept-encoding": "identity", "if-none-match": gzip_etag}).status_code
        == 200
    )
    assert (
        client.get("/resource.txt", headers={"accept-encoding": "gzip", "if-none-match": identity_etag}).status_code
        == 200
    )


@pytest.mark.anyio
async def test_conditional_304_sends_zero_body_bytes(tmp_path: Path) -> None:
    (tmp_path / "resource.txt").write_bytes(b"x" * 4000)
    app = GZipMiddleware(StaticFiles(directory=tmp_path))

    async def call(headers: dict[str, str]) -> list[Message]:
        events: list[Message] = []
        scope: Scope = {
            "type": "http",
            "method": "GET",
            "path": "/resource.txt",
            "headers": [(key.encode("latin-1"), value.encode("latin-1")) for key, value in headers.items()],
            "extensions": {},
            "asgi": {"spec_version": "2.4"},
        }

        async def receive() -> Message:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: Message) -> None:
            events.append(message)

        await app(scope, receive, send)
        return events

    first = await call({"accept-encoding": "gzip"})
    etag = Headers(raw=first[0]["headers"])["etag"]
    assert sum(len(message.get("body", b"")) for message in first) > 0

    conditional = await call({"accept-encoding": "gzip", "if-none-match": etag})

    assert conditional[0]["status"] == 304
    assert Headers(raw=conditional[0]["headers"])["vary"] == "Accept-Encoding"
    assert sum(len(message.get("body", b"")) for message in conditional) == 0


def test_transform_can_refine_explicit_response_etag() -> None:
    async def endpoint(scope: Scope, receive: Receive, send: Send) -> None:
        response = PlainTextResponse("x" * 4000)
        response.set_etag('"base"')
        await response(scope, receive, send)

    client = TestClient(GZipMiddleware(endpoint))
    compressed = client.get("/", headers={"accept-encoding": "gzip"})

    assert compressed.status_code == 200
    assert compressed.headers["etag"] != '"base"'
    assert compressed.headers["etag"].startswith('"base-')
    assert compressed.headers["vary"] == "Accept-Encoding"


class LocalizationMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        commit = get_response_commit(scope)
        language = Headers(scope=scope).get("accept-language", "en").split(",", 1)[0].strip()

        def localize(headers: Any) -> None:
            headers["content-language"] = language
            etag = headers.get("etag")
            if etag is not None:
                headers["etag"] = derive_variant_etag(etag, language)
            commit.add_vary("Accept-Language")

        commit.register(localize)
        await self.app(scope, receive, send)


@pytest.mark.parametrize("localization_first", [True, False])
def test_registered_transform_commits_before_conditional_match(tmp_path: Path, localization_first: bool) -> None:
    (tmp_path / "resource.txt").write_bytes(b"x" * 4000)
    static = StaticFiles(directory=tmp_path)
    if localization_first:
        app: ASGIApp = GZipMiddleware(LocalizationMiddleware(static))
    else:
        app = LocalizationMiddleware(GZipMiddleware(static))
    client = TestClient(app)

    first = client.get("/resource.txt", headers={"accept-encoding": "gzip", "accept-language": "fr"})
    etag = first.headers["etag"]
    assert first.status_code == 200
    assert first.headers["content-language"] == "fr"
    assert {value.strip() for value in first.headers["vary"].split(",")} == {
        "Accept-Encoding",
        "Accept-Language",
    }

    conditional = client.get(
        "/resource.txt",
        headers={"accept-encoding": "gzip", "accept-language": "fr", "if-none-match": etag},
    )
    assert conditional.status_code == 304
    assert conditional.content == b""
    assert conditional.headers["etag"] == etag
    assert conditional.headers["content-language"] == "fr"
    assert {value.strip() for value in conditional.headers["vary"].split(",")} == {
        "Accept-Encoding",
        "Accept-Language",
    }

    other_language = client.get(
        "/resource.txt",
        headers={"accept-encoding": "gzip", "accept-language": "en", "if-none-match": etag},
    )
    assert other_language.status_code == 200
    assert other_language.headers["etag"] != etag


class _WrappedStream:
    def __init__(self, iterator: AsyncIterator[bytes] | _WrappedStream) -> None:
        self.iterator = iterator
        self.closed = False

    def __aiter__(self) -> _WrappedStream:
        return self

    async def __anext__(self) -> bytes:
        return await self.iterator.__anext__()

    async def aclose(self) -> None:
        self.closed = True
        await self.iterator.aclose()


def test_conditional_stream_response_closes_actual_wrapper_chain() -> None:
    closed: list[str] = []

    async def body() -> AsyncIterator[bytes]:
        try:
            yield b"streamed"
        finally:
            closed.append("body")

    inner = _WrappedStream(body())
    stream = _WrappedStream(inner)

    async def endpoint(scope: Scope, receive: Receive, send: Send) -> None:
        response = StreamingResponse(stream)
        response.set_etag('"stream"')
        await response(scope, receive, send)

    client = TestClient(endpoint)
    response = client.get("/", headers={"if-none-match": '"stream"'})

    assert response.status_code == 304
    assert response.content == b""
    assert stream.closed is True
    assert inner.closed is True


def test_unstable_or_missing_tag_does_not_match_wildcard() -> None:
    async def endpoint(scope: Scope, receive: Receive, send: Send) -> None:
        response = Response(b"dynamic")
        response.set_etag(None, stable=False)
        await response(scope, receive, send)

    response = TestClient(endpoint).get("/", headers={"if-none-match": "*"})

    assert response.status_code == 200
    assert response.content == b"dynamic"
