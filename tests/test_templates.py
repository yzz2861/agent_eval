from __future__ import annotations

import asyncio
import contextlib
import os
from pathlib import Path
from typing import Any

import jinja2
import pytest

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route
from starlette.templating import Jinja2Templates, StreamingTemplateResponse
from tests.types import TestClientFactory


def test_templates(tmpdir: Path, test_client_factory: TestClientFactory) -> None:
    path = os.path.join(tmpdir, "index.html")
    with open(path, "w") as file:
        file.write("<html>Hello, <a href='{{ url_for('homepage') }}'>world</a></html>")

    def homepage(request: Request) -> Response:
        return templates.TemplateResponse(request, "index.html")

    app = Starlette(debug=True, routes=[Route("/", endpoint=homepage)])
    templates = Jinja2Templates(directory=str(tmpdir))

    client = test_client_factory(app)
    response = client.get("/")
    assert response.text == "<html>Hello, <a href='http://testserver/'>world</a></html>"
    assert response.template.name == "index.html"  # type: ignore
    assert set(response.context.keys()) == {"request"}  # type: ignore


def test_templates_autoescape(tmp_path: Path) -> None:
    path = tmp_path / "index.html"
    path.write_text("Hello, {{ name }}")

    templates = Jinja2Templates(directory=tmp_path)
    template = templates.get_template("index.html")
    assert (
        template.render(name="<script>alert('XSS')</script>")
        == "Hello, &lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;"
    )


def test_calls_context_processors(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    path = tmp_path / "index.html"
    path.write_text("<html>Hello {{ username }}</html>")

    def homepage(request: Request) -> Response:
        return templates.TemplateResponse(request, "index.html")

    def hello_world_processor(request: Request) -> dict[str, str]:
        return {"username": "World"}

    app = Starlette(
        debug=True,
        routes=[Route("/", endpoint=homepage)],
    )
    templates = Jinja2Templates(
        directory=tmp_path,
        context_processors=[
            hello_world_processor,
        ],
    )

    client = test_client_factory(app)
    response = client.get("/")
    assert response.text == "<html>Hello World</html>"
    assert response.template.name == "index.html"  # type: ignore
    assert set(response.context.keys()) == {"request", "username"}  # type: ignore


def test_template_with_middleware(tmpdir: Path, test_client_factory: TestClientFactory) -> None:
    path = os.path.join(tmpdir, "index.html")
    with open(path, "w") as file:
        file.write("<html>Hello, <a href='{{ url_for('homepage') }}'>world</a></html>")

    def homepage(request: Request) -> Response:
        return templates.TemplateResponse(request, "index.html")

    class CustomMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
            return await call_next(request)

    app = Starlette(
        debug=True,
        routes=[Route("/", endpoint=homepage)],
        middleware=[Middleware(CustomMiddleware)],
    )
    templates = Jinja2Templates(directory=str(tmpdir))

    client = test_client_factory(app)
    response = client.get("/")
    assert response.text == "<html>Hello, <a href='http://testserver/'>world</a></html>"
    assert response.template.name == "index.html"  # type: ignore
    assert set(response.context.keys()) == {"request"}  # type: ignore


def test_templates_with_directories(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    dir_a = tmp_path.resolve() / "a"
    dir_a.mkdir()
    template_a = dir_a / "template_a.html"
    template_a.write_text("<html><a href='{{ url_for('page_a') }}'></a> a</html>")

    def page_a(request: Request) -> Response:
        return templates.TemplateResponse(request, "template_a.html")

    dir_b = tmp_path.resolve() / "b"
    dir_b.mkdir()
    template_b = dir_b / "template_b.html"
    template_b.write_text("<html><a href='{{ url_for('page_b') }}'></a> b</html>")

    def page_b(request: Request) -> Response:
        return templates.TemplateResponse(request, "template_b.html")

    app = Starlette(
        debug=True,
        routes=[Route("/a", endpoint=page_a), Route("/b", endpoint=page_b)],
    )
    templates = Jinja2Templates(directory=[dir_a, dir_b])

    client = test_client_factory(app)
    response = client.get("/a")
    assert response.text == "<html><a href='http://testserver/a'></a> a</html>"
    assert response.template.name == "template_a.html"  # type: ignore
    assert set(response.context.keys()) == {"request"}  # type: ignore

    response = client.get("/b")
    assert response.text == "<html><a href='http://testserver/b'></a> b</html>"
    assert response.template.name == "template_b.html"  # type: ignore
    assert set(response.context.keys()) == {"request"}  # type: ignore


def test_templates_require_directory_or_environment() -> None:
    with pytest.raises(AssertionError, match="either 'directory' or 'env' arguments must be passed"):
        Jinja2Templates()  # type: ignore[call-overload]


def test_templates_require_directory_or_environment_not_both() -> None:
    with pytest.raises(AssertionError, match="either 'directory' or 'env' arguments must be passed"):
        Jinja2Templates(directory="dir", env=jinja2.Environment())  # type: ignore[call-overload]


def test_templates_with_directory(tmpdir: Path) -> None:
    path = os.path.join(tmpdir, "index.html")
    with open(path, "w") as file:
        file.write("Hello")

    templates = Jinja2Templates(directory=str(tmpdir))
    template = templates.get_template("index.html")
    assert template.render({}) == "Hello"


def test_templates_with_environment(tmpdir: Path, test_client_factory: TestClientFactory) -> None:
    path = os.path.join(tmpdir, "index.html")
    with open(path, "w") as file:
        file.write("<html>Hello, <a href='{{ url_for('homepage') }}'>world</a></html>")

    def homepage(request: Request) -> Response:
        return templates.TemplateResponse(request, "index.html")

    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tmpdir)))
    app = Starlette(
        debug=True,
        routes=[Route("/", endpoint=homepage)],
    )
    templates = Jinja2Templates(env=env)
    client = test_client_factory(app)
    response = client.get("/")
    assert response.text == "<html>Hello, <a href='http://testserver/'>world</a></html>"
    assert response.template.name == "index.html"  # type: ignore
    assert set(response.context.keys()) == {"request"}  # type: ignore


# ---------------------------------------------------------------------------
# Streaming template responses
# ---------------------------------------------------------------------------

SEGMENT_TEMPLATE_DIR = Path(__file__).parent / "templates"
SEGMENT_TEMPLATE_NAME = "admin_chunks.html"


class _SegmentRenderError(jinja2.TemplateError):
    pass


class _FailingSegmentValue:
    def __init__(self, label: str) -> None:
        self.label = label

    def __str__(self) -> str:
        raise _SegmentRenderError(self.label)


def _segment_context(mode: str) -> dict[str, Any]:
    return {
        "first_value": _FailingSegmentValue("first segment variable") if mode == "first" else "first segment ok",
        "second_value": _FailingSegmentValue("second segment variable") if mode == "second" else "second segment ok",
    }


def _segment_app(*, exception_handler: bool) -> Starlette:
    templates = Jinja2Templates(directory=str(SEGMENT_TEMPLATE_DIR))

    async def admin(request: Request) -> Response:
        mode = request.query_params.get("mode", "first")
        return templates.TemplateResponse(
            request,
            SEGMENT_TEMPLATE_NAME,
            _segment_context(mode),
            stream=True,
        )

    if exception_handler:

        async def handle_template_error(request: Request, exc: Exception) -> HTMLResponse:
            return HTMLResponse("ERROR_PAGE", status_code=500)

        return Starlette(
            routes=[Route("/admin", endpoint=admin)],
            exception_handlers={jinja2.TemplateError: handle_template_error},
        )

    return Starlette(routes=[Route("/admin", endpoint=admin)])


def _asgi_scope() -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/admin",
        "raw_path": b"/admin",
        "query_string": b"",
        "headers": [],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
        "root_path": "",
    }


async def _collect_response(
    response: StreamingTemplateResponse, scope: dict[str, Any]
) -> tuple[list[dict[str, Any]], BaseException | None]:
    messages: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    error: BaseException | None = None
    try:
        await response(scope, receive, send)  # type: ignore[arg-type]
    except BaseException as exc:  # pragma: no cover - asserted by callers
        error = exc
    return messages, error


def test_template_response_stream_flag_is_explicit_and_sync_is_default(tmp_path: Path) -> None:
    (tmp_path / "page.html").write_text("<html>{{ name }}</html>")
    templates = Jinja2Templates(directory=tmp_path)
    request = Request(_asgi_scope())

    sync_response = templates.TemplateResponse(request, "page.html", {"name": "sync"})
    assert type(sync_response).__name__ == "_TemplateResponse"

    stream_response = templates.TemplateResponse(request, "page.html", {"name": "stream"}, stream=True)
    assert isinstance(stream_response, StreamingTemplateResponse)
    assert stream_response.media_type == "text/html"

    factory_response = templates.StreamingTemplateResponse(request, "page.html", {"name": "factory"})
    assert isinstance(factory_response, StreamingTemplateResponse)


def test_streaming_template_response_assembles_all_chunks(
    tmp_path: Path, test_client_factory: TestClientFactory
) -> None:
    (tmp_path / "list.html").write_text("{% for item in items %}<li>{{ item }}</li>{% endfor %}")
    templates = Jinja2Templates(directory=tmp_path)

    def homepage(request: Request) -> Response:
        return templates.TemplateResponse(request, "list.html", {"items": ["a", "b", "c"]}, stream=True)

    app = Starlette(routes=[Route("/", endpoint=homepage)])
    client = test_client_factory(app)
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html; charset=utf-8")
    assert response.text == "<li>a</li><li>b</li><li>c</li>"
    assert response.template.name == "list.html"  # type: ignore[attr-defined]
    assert response.context["items"] == ["a", "b", "c"]  # type: ignore[attr-defined]


def test_sync_template_response_still_renders_eagerly(
    test_client_factory: TestClientFactory,
) -> None:
    templates = Jinja2Templates(directory=str(SEGMENT_TEMPLATE_DIR))

    async def admin(request: Request) -> Response:
        return templates.TemplateResponse(request, SEGMENT_TEMPLATE_NAME, _segment_context("second"))

    async def handle_template_error(request: Request, exc: Exception) -> HTMLResponse:
        return HTMLResponse("SYNC_ERROR_PAGE", status_code=500)

    app = Starlette(
        routes=[Route("/admin", endpoint=admin)],
        exception_handlers={jinja2.TemplateError: handle_template_error},
    )
    client = test_client_factory(app)

    response = client.get("/admin?mode=second")

    assert response.status_code == 500
    assert response.text == "SYNC_ERROR_PAGE"


def test_streaming_first_segment_error_is_handled_before_response_start(
    test_client_factory: TestClientFactory,
) -> None:
    client = test_client_factory(_segment_app(exception_handler=True))

    response = client.get("/admin?mode=first")

    assert response.status_code == 500
    assert response.text == "ERROR_PAGE"


def test_streaming_second_segment_error_keeps_first_segment_bytes(
    test_client_factory: TestClientFactory,
) -> None:
    client = test_client_factory(_segment_app(exception_handler=False), raise_server_exceptions=False)

    with client.stream("GET", "/admin?mode=second") as response:
        assert response.status_code == 200
        received = b"".join(response.iter_bytes())

    assert b'id="segment-1"' in received
    assert b'id="segment-2"' not in received


def test_streaming_template_early_error_sends_no_start_message() -> None:
    templates = Jinja2Templates(directory=str(SEGMENT_TEMPLATE_DIR))
    template = templates.get_template(SEGMENT_TEMPLATE_NAME)
    response = StreamingTemplateResponse(template, _segment_context("first"))

    messages, error = asyncio.run(_collect_response(response, _asgi_scope()))

    assert isinstance(error, _SegmentRenderError)
    assert messages == []


def test_streaming_template_late_error_sends_start_and_first_chunk() -> None:
    templates = Jinja2Templates(directory=str(SEGMENT_TEMPLATE_DIR))
    template = templates.get_template(SEGMENT_TEMPLATE_NAME)
    response = StreamingTemplateResponse(template, _segment_context("second"))

    messages, error = asyncio.run(_collect_response(response, _asgi_scope()))

    assert isinstance(error, _SegmentRenderError)
    assert messages[0]["type"] == "http.response.start"
    assert messages[0]["status"] == 200
    body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
    assert b'id="segment-1"' in body
    assert b'id="segment-2"' not in body
    assert messages[-1]["type"] == "http.response.body"
    assert messages[-1]["more_body"] is True


def test_streaming_template_cancellation_closes_template_generator() -> None:
    class TrackedGenerator:
        def __init__(self, generator: Any) -> None:
            self._generator = generator
            self.closed = False

        def __iter__(self) -> TrackedGenerator:
            return self

        def __next__(self) -> Any:
            return next(self._generator)

        def close(self) -> None:
            self.closed = True
            self._generator.close()

    class TrackedTemplate:
        def __init__(self, template: jinja2.Template) -> None:
            self._template = template
            self.generators: list[TrackedGenerator] = []

        def generate(self, context: dict[str, Any]) -> TrackedGenerator:
            generator = TrackedGenerator(self._template.generate(context))
            self.generators.append(generator)
            return generator

    template = TrackedTemplate(
        jinja2.Environment(autoescape=True).from_string("{% for item in items %}<li>{{ item }}</li>{% endfor %}")
    )
    response = StreamingTemplateResponse(template, {"items": ["a", "b", "c"]})
    messages: list[dict[str, Any]] = []

    async def drive() -> None:
        send_entered = asyncio.Event()
        release_send = asyncio.Event()

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            messages.append(message)
            if message["type"] == "http.response.body" and message.get("more_body"):
                send_entered.set()
                await release_send.wait()

        task = asyncio.create_task(response(_asgi_scope(), receive, send))  # type: ignore[arg-type]
        await send_entered.wait()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    asyncio.run(drive())

    assert len(template.generators) == 1
    assert template.generators[0].closed is True
    assert messages[0]["type"] == "http.response.start"
    assert messages[0]["status"] == 200
