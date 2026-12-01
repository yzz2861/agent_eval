from __future__ import annotations

import io
import json
import os
import typing as t

import pytest
from werkzeug import Request
from werkzeug import wsgi
from werkzeug.exceptions import BadRequest
from werkzeug.exceptions import ClientDisconnected
from werkzeug.test import create_environ
from werkzeug.test import EnvironBuilder
from werkzeug.test import run_wsgi_app
from werkzeug.wrappers import Response
from werkzeug.wsgi import _RangeWrapper
from werkzeug.wsgi import ClosingIterator
from werkzeug.wsgi import stream_with_context
from werkzeug.wsgi import StreamScope


@pytest.mark.parametrize(
    ("environ", "expect"),
    (
        pytest.param({"HTTP_HOST": "spam"}, "spam", id="host"),
        pytest.param({"HTTP_HOST": "spam:80"}, "spam", id="host, strip http port"),
        pytest.param(
            {"wsgi.url_scheme": "https", "HTTP_HOST": "spam:443"},
            "spam",
            id="host, strip https port",
        ),
        pytest.param({"HTTP_HOST": "spam:8080"}, "spam:8080", id="host, custom port"),
        pytest.param(
            {"HTTP_HOST": "spam", "SERVER_NAME": "eggs", "SERVER_PORT": "80"},
            "spam",
            id="prefer host",
        ),
        pytest.param(
            {"SERVER_NAME": "eggs", "SERVER_PORT": "80"},
            "eggs",
            id="name, ignore http port",
        ),
        pytest.param(
            {"wsgi.url_scheme": "https", "SERVER_NAME": "eggs", "SERVER_PORT": "443"},
            "eggs",
            id="name, ignore https port",
        ),
        pytest.param(
            {"SERVER_NAME": "eggs", "SERVER_PORT": "8080"},
            "eggs:8080",
            id="name, custom port",
        ),
        pytest.param(
            {"HTTP_HOST": "ham", "HTTP_X_FORWARDED_HOST": "eggs"},
            "ham",
            id="ignore x-forwarded-host",
        ),
    ),
)
def test_get_host(environ, expect):
    environ.setdefault("wsgi.url_scheme", "http")
    request = Request(environ)
    assert request.host == expect


def test_path_info_and_script_name_fetching():
    request = EnvironBuilder(
        "/\N{SNOWMAN}", "http://example.com/\N{COMET}/"
    ).get_request()
    assert request.path == "/\N{SNOWMAN}"


def test_limited_stream():
    class RaisingLimitedStream(wsgi._LimitedStream):
        def on_exhausted(self):
            raise BadRequest("input stream exhausted")

    data = io.BytesIO(b"123456")
    stream = RaisingLimitedStream(data, 3)
    assert stream.read() == b"123"
    pytest.raises(BadRequest, stream.read)

    data = io.BytesIO(b"123456")
    stream = RaisingLimitedStream(data, 3)
    assert stream.tell() == 0
    assert stream.read(1) == b"1"
    assert stream.tell() == 1
    assert stream.read(1) == b"2"
    assert stream.tell() == 2
    assert stream.read(1) == b"3"
    assert stream.tell() == 3
    pytest.raises(BadRequest, stream.read)

    data = io.BytesIO(b"123456\nabcdefg")
    stream = wsgi._LimitedStream(data, 9)
    assert stream.readline() == b"123456\n"
    assert stream.readline() == b"ab"

    data = io.BytesIO(b"123456\nabcdefg")
    stream = wsgi._LimitedStream(data, 9)
    assert stream.readlines() == [b"123456\n", b"ab"]

    data = io.BytesIO(b"123\n456\nabcdefg")
    stream = wsgi._LimitedStream(data, 9)
    assert stream.readlines(2) == [b"123\n"]
    assert stream.readlines() == [b"456\n", b"a"]

    data = io.BytesIO(b"123456\nabcdefg")
    stream = wsgi._LimitedStream(data, 9)
    assert stream.readline(100) == b"123456\n"

    data = io.BytesIO(b"123456\nabcdefg")
    stream = wsgi._LimitedStream(data, 9)
    assert stream.readlines(100) == [b"123456\n", b"ab"]

    data = io.BytesIO(b"123456")
    stream = wsgi._LimitedStream(data, 3)
    assert stream.read(1) == b"1"
    assert stream.read(1) == b"2"
    assert stream.read() == b"3"
    assert stream.read() == b""

    data = io.BytesIO(b"123456")
    stream = wsgi._LimitedStream(data, 3)
    assert stream.read(-1) == b"123"

    data = io.BytesIO(b"123456")
    stream = wsgi._LimitedStream(data, 0)
    assert stream.read(-1) == b""

    stream = wsgi._LimitedStream(io.BytesIO(b"123\n456\n"), 8)
    assert list(stream) == [b"123\n", b"456\n"]


def test_limited_stream_json_load():
    stream = wsgi._LimitedStream(io.BytesIO(b'{"hello": "test"}'), 17)
    # flask.json adapts bytes to text with TextIOWrapper
    # this expects stream.readable() to exist and return true
    stream = io.TextIOWrapper(io.BufferedReader(stream), "UTF-8")
    data = json.load(stream)
    assert data == {"hello": "test"}


def test_limited_stream_disconnection():
    # disconnect because stream returns zero bytes
    stream = wsgi._LimitedStream(io.BytesIO(), 255)
    with pytest.raises(ClientDisconnected):
        stream.read()

    # disconnect because stream is closed
    data = io.BytesIO(b"x" * 255)
    data.close()
    stream = wsgi._LimitedStream(data, 255)

    with pytest.raises(ClientDisconnected):
        stream.read()


def test_limited_stream_read_with_raw_io():
    class OneByteStream(t.BinaryIO):
        def __init__(self, buf: bytes) -> None:
            self.buf = buf
            self.pos = 0

        def read(self, size: int | None = None) -> bytes:
            """Return one byte at a time regardless of requested size."""

            if size is None or size == -1:
                raise ValueError("expected read to be called with specific limit")

            if size == 0 or len(self.buf) < self.pos:
                return b""

            b = self.buf[self.pos : self.pos + 1]
            self.pos += 1
            return b

    stream = wsgi._LimitedStream(OneByteStream(b"foo"), 4)
    assert stream.read(5) == b"f"
    assert stream.read(5) == b"o"
    assert stream.read(5) == b"o"

    # The stream has fewer bytes (3) than the limit (4), therefore the read returns 0
    # bytes before the limit is reached.
    with pytest.raises(ClientDisconnected):
        stream.read(5)

    stream = wsgi._LimitedStream(OneByteStream(b"foo123"), 3)
    assert stream.read(5) == b"f"
    assert stream.read(5) == b"o"
    assert stream.read(5) == b"o"
    # The limit was reached, therefore the wrapper is exhausted, not disconnected.
    assert stream.read(5) == b""

    stream = wsgi._LimitedStream(OneByteStream(b"foo"), 3)
    assert stream.read() == b"foo"

    stream = wsgi._LimitedStream(OneByteStream(b"foo"), 2)
    assert stream.read() == b"fo"


def test_get_host_fallback():
    request = EnvironBuilder(
        environ_overrides={
            "HTTP_HOST": None,
            "SERVER_NAME": "a.test",
            "SERVER_PORT": 80,
        }
    ).get_request()
    assert request.host == "a.test"

    request = EnvironBuilder(
        environ_overrides={
            "HTTP_HOST": None,
            "SERVER_NAME": "a.test",
            "SERVER_PORT": 81,
        }
    ).get_request()
    assert request.host == "a.test:81"


def test_get_current_url_unicode():
    request = EnvironBuilder(query_string="a=b&c=d&e=Ï").get_request()
    assert request.url == "http://localhost/?a=b&c=d&e=Ï"


def test_get_current_url_invalid_utf8():
    env = create_environ()
    # set the query string *after* wsgi dance, so Ï is invalid
    env["QUERY_STRING"] = "a=b&c=d&e=Ï"
    request = Request(env)
    # it remains percent-encoded
    assert request.url == "http://localhost/?a=b&c=d&e=%CF"


def test_range_wrapper():
    response = Response(b"Hello World")
    range_wrapper = _RangeWrapper(response.response, 6, 4)
    assert next(range_wrapper) == b"Worl"

    response = Response(b"Hello World")
    range_wrapper = _RangeWrapper(response.response, 1, 0)
    with pytest.raises(StopIteration):
        next(range_wrapper)

    response = Response(b"Hello World")
    range_wrapper = _RangeWrapper(response.response, 6, 100)
    assert next(range_wrapper) == b"World"

    response = Response(x for x in (b"He", b"ll", b"o ", b"Wo", b"rl", b"d"))
    range_wrapper = _RangeWrapper(response.response, 6, 4)
    assert not range_wrapper.seekable
    assert next(range_wrapper) == b"Wo"
    assert next(range_wrapper) == b"rl"

    response = Response(x for x in (b"He", b"ll", b"o W", b"o", b"rld"))
    range_wrapper = _RangeWrapper(response.response, 6, 4)
    assert next(range_wrapper) == b"W"
    assert next(range_wrapper) == b"o"
    assert next(range_wrapper) == b"rl"
    with pytest.raises(StopIteration):
        next(range_wrapper)

    response = Response(x for x in (b"Hello", b" World"))
    range_wrapper = _RangeWrapper(response.response, 1, 1)
    assert next(range_wrapper) == b"e"
    with pytest.raises(StopIteration):
        next(range_wrapper)

    resources = os.path.join(os.path.dirname(__file__), "res")
    with open(os.path.join(resources, "test.txt"), "rb") as f:
        response = Response(f)
        range_wrapper = _RangeWrapper(response.response, 1, 2)
        assert range_wrapper.seekable
        assert next(range_wrapper) == b"OU"
        with pytest.raises(StopIteration):
            next(range_wrapper)

    with open(os.path.join(resources, "test.txt"), "rb") as f:
        response = Response(f)
        range_wrapper = _RangeWrapper(response.response, 2)
        assert next(range_wrapper) == b"UND\n"
        with pytest.raises(StopIteration):
            next(range_wrapper)


def test_closing_iterator():
    class Namespace:
        got_close = False
        got_additional = False

    class Response:
        def __init__(self, environ, start_response):
            self.start = start_response

        # Return a generator instead of making the object its own
        # iterator. This ensures that ClosingIterator calls close on
        # the iterable (the object), not the iterator.
        def __iter__(self):
            self.start("200 OK", [("Content-Type", "text/plain")])
            yield "some content"

        def close(self):
            Namespace.got_close = True

    def additional():
        Namespace.got_additional = True

    def app(environ, start_response):
        return ClosingIterator(Response(environ, start_response), additional)

    app_iter, status, headers = run_wsgi_app(app, create_environ(), buffered=True)

    assert "".join(app_iter) == "some content"
    assert Namespace.got_close
    assert Namespace.got_additional


class TrackingResource:
    def __init__(self, events: list[str], name: str, fail: bool = False) -> None:
        self.events = events
        self.name = name
        self.fail = fail

    def __enter__(self) -> TrackingResource:
        self.events.append(f"enter {self.name}")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.events.append(f"exit {self.name}")

        if self.fail:
            raise RuntimeError(f"cleanup {self.name}")


class TrackingIterator:
    def __init__(self, events: list[str], fail_after: int | None = None) -> None:
        self.events = events
        self.fail_after = fail_after
        self.index = 0

    def __iter__(self) -> TrackingIterator:
        return self

    def __next__(self) -> bytes:
        if self.fail_after is not None and self.index == self.fail_after:
            raise RuntimeError("read failure")

        if self.index == 3:
            raise StopIteration

        value = f"chunk-{self.index}".encode()
        self.index += 1
        self.events.append(("byte", value))
        return value

    def close(self) -> None:
        self.events.append("close iterator")


def test_stream_scope_closes_without_consumption():
    events: list[str] = []
    stream = stream_with_context(
        TrackingIterator(events),
        TrackingResource(events, "first"),
        TrackingResource(events, "second"),
    )

    stream.close()
    stream.close()

    assert events == [
        "enter first",
        "enter second",
        "close iterator",
        "exit second",
        "exit first",
    ]


def test_stream_scope_context_enter_error_closes_iterator():
    events: list[str] = []

    class FailingResource(TrackingResource):
        def __enter__(self) -> FailingResource:
            super().__enter__()
            raise RuntimeError("enter failure")

    stream = StreamScope(TrackingIterator(events), FailingResource(events, "broken"))

    with pytest.raises(RuntimeError, match="enter failure"):
        next(stream)

    assert events == ["enter broken", "close iterator"]


def test_stream_scope_partial_consumption_close_order():
    events: list[str | tuple[str, bytes]] = []
    stream = StreamScope(
        TrackingIterator(events),
        TrackingResource(events, "first"),
        TrackingResource(events, "second"),
    )

    assert next(stream) == b"chunk-0"
    assert next(stream) == b"chunk-1"
    stream.close()

    assert events == [
        "enter first",
        "enter second",
        ("byte", b"chunk-0"),
        ("byte", b"chunk-1"),
        "close iterator",
        "exit second",
        "exit first",
    ]


def test_stream_scope_exhaustion_closes_resources():
    events: list[str | tuple[str, bytes]] = []
    stream = StreamScope(TrackingIterator(events), TrackingResource(events, "resource"))

    assert list(stream) == [b"chunk-0", b"chunk-1", b"chunk-2"]

    assert events == [
        "enter resource",
        ("byte", b"chunk-0"),
        ("byte", b"chunk-1"),
        ("byte", b"chunk-2"),
        "close iterator",
        "exit resource",
    ]


def test_stream_scope_preserves_read_error_with_cleanup_error():
    events: list[str | tuple[str, bytes]] = []
    stream = StreamScope(
        TrackingIterator(events, fail_after=1),
        TrackingResource(events, "resource", fail=True),
    )

    assert next(stream) == b"chunk-0"

    with pytest.raises(ExceptionGroup) as exc_info:
        next(stream)

    assert [type(exc).__name__ for exc in exc_info.value.exceptions] == [
        "RuntimeError",
        "RuntimeError",
    ]
    assert str(exc_info.value.exceptions[0]) == "read failure"
    assert str(exc_info.value.exceptions[1]) == "cleanup resource"
    assert events == [
        "enter resource",
        ("byte", b"chunk-0"),
        "close iterator",
        "exit resource",
    ]


def test_stream_scope_close_cleanup_error():
    events: list[str] = []
    stream = StreamScope(
        TrackingIterator(events),
        TrackingResource(events, "resource", fail=True),
    )

    next(stream)

    with pytest.raises(ExceptionGroup) as exc_info:
        stream.close()

    assert len(exc_info.value.exceptions) == 1
    assert str(exc_info.value.exceptions[0]) == "cleanup resource"
    assert events == [
        "enter resource",
        ("byte", b"chunk-0"),
        "close iterator",
        "exit resource",
    ]


def test_stream_scope_multiple_cleanup_errors():
    events: list[str] = []
    stream = StreamScope(
        TrackingIterator(events),
        TrackingResource(events, "first", fail=True),
        TrackingResource(events, "second", fail=True),
    )

    next(stream)

    with pytest.raises(ExceptionGroup) as exc_info:
        stream.close()

    assert [str(exc) for exc in exc_info.value.exceptions] == [
        "cleanup second",
        "cleanup first",
    ]
    assert events == [
        "enter first",
        "enter second",
        ("byte", b"chunk-0"),
        "close iterator",
        "exit second",
        "exit first",
    ]
