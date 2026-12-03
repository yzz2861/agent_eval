from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from os import PathLike
from typing import TYPE_CHECKING, Any, Literal, overload

import anyio

from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import URL
from starlette.requests import Request
from starlette.responses import HTMLResponse, StreamingResponse
from starlette.types import Receive, Scope, Send

try:
    import jinja2

    # @contextfunction was renamed to @pass_context in Jinja 3.0, and was removed in 3.1
    # hence we try to get pass_context (most installs will be >=3.1)
    # and fall back to contextfunction,
    # adding a type ignore for mypy to let us access an attribute that may not exist
    if TYPE_CHECKING:
        pass_context = jinja2.pass_context
    else:
        if hasattr(jinja2, "pass_context"):
            pass_context = jinja2.pass_context
        else:  # pragma: no cover
            pass_context = jinja2.contextfunction  # type: ignore[attr-defined]
except ImportError as _import_error:  # pragma: no cover
    raise ImportError("jinja2 must be installed to use Jinja2Templates") from _import_error


class _TemplateResponse(HTMLResponse):
    def __init__(
        self,
        template: Any,
        context: dict[str, Any],
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
    ):
        self.template = template
        self.context = context
        content = template.render(context)
        super().__init__(content, status_code, headers, media_type, background)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = self.context.get("request", {})
        extensions = request.get("extensions", {})
        if "http.response.debug" in extensions:  # pragma: no branch
            await send({"type": "http.response.debug", "info": {"template": self.template, "context": self.context}})
        await super().__call__(scope, receive, send)


class _TemplateStreamExhausted(Exception):
    """Raised inside the threadpool when a Jinja generator is exhausted."""


def _next_template_chunk(generator: Iterator[Any]) -> Any:
    try:
        return next(generator)
    except StopIteration:
        # StopIteration cannot cross the threadpool/generator boundary cleanly,
        # so it is coerced into a regular exception.
        raise _TemplateStreamExhausted from None


def _close_template_generator(generator: Iterator[Any]) -> None:
    close = getattr(generator, "close", None)
    if callable(close):
        close()


class _TemplateChunkStream(AsyncIterator[bytes]):
    """Async byte stream backed by a synchronous Jinja template generator.

    Jinja renders templates synchronously, so every call to next() is run in
    the worker threadpool. Chunks are encoded to UTF-8 bytes before being
    yielded to the response.
    """

    def __init__(self, template: Any, context: dict[str, Any], charset: str) -> None:
        self._generator: Iterator[Any] = iter(template.generate(context))
        self._charset = charset
        self._closed = False

    def __aiter__(self) -> _TemplateChunkStream:
        return self

    async def __anext__(self) -> bytes:
        try:
            chunk = await run_in_threadpool(_next_template_chunk, self._generator)
        except _TemplateStreamExhausted:
            raise StopAsyncIteration from None
        return self._encode_chunk(chunk)

    def _encode_chunk(self, chunk: Any) -> bytes:
        if isinstance(chunk, memoryview):
            return chunk.tobytes()
        if isinstance(chunk, bytes):
            return chunk
        return str(chunk).encode(self._charset)

    async def aclose(self) -> None:
        """Close the underlying Jinja generator and release rendered state."""
        if self._closed:
            return
        self._closed = True
        await run_in_threadpool(_close_template_generator, self._generator)


class StreamingTemplateResponse(StreamingResponse):
    """Stream a Jinja2 template as an HTML response, chunk by chunk.

    The template is rendered incrementally with template.generate(context)
    instead of being fully rendered up front like _TemplateResponse. This is
    the explicit streaming mode for long pages that should be delivered in
    segments.

    The first rendered chunk is produced before the http.response.start
    message is sent. A failure while rendering that opening part of the
    template therefore propagates before the status code and headers are
    committed, allowing the application exception handlers and any custom
    error page to take over. Failures raised while rendering later chunks
    happen after the response has started and the first bytes have been sent,
    so the status code can no longer be changed.

    Streaming is cancelled when the client disconnects or the request task is
    cancelled; the underlying template generator is then closed deterministically.
    """

    media_type = "text/html"

    def __init__(
        self,
        template: Any,
        context: dict[str, Any],
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
    ) -> None:
        self.template = template
        self.context = context
        self._template_stream = _TemplateChunkStream(template, context, charset=self.charset)
        super().__init__(
            self._template_stream,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
            background=background,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = self.context.get("request", {})
        extensions = request.get("extensions", {})
        if "http.response.debug" in extensions:  # pragma: no branch
            await send(
                {
                    "type": "http.response.debug",
                    "info": {"template": self.template, "context": self.context},
                }
            )
        await super().__call__(scope, receive, send)

    async def stream_response(self, send: Send) -> None:
        stream = self._template_stream
        try:
            # Prime the renderer before committing the response. If the first
            # chunk cannot be produced, the exception reaches the application
            # before any http.response.start message is sent.
            try:
                first_chunk = await stream.__anext__()
            except StopAsyncIteration:
                await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return

            await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
            await send({"type": "http.response.body", "body": first_chunk, "more_body": True})

            async for chunk in stream:
                await send({"type": "http.response.body", "body": chunk, "more_body": True})

            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            # Shielded so client-disconnect cancellation cannot skip generator
            # cleanup and leave template resources such as loop iterators open.
            with anyio.CancelScope(shield=True):
                await stream.aclose()


class Jinja2Templates:
    """Jinja2 template renderer.

    Example:
        ```python
        from starlette.templating import Jinja2Templates

        templates = Jinja2Templates(directory="templates")

        async def homepage(request: Request) -> Response:
            return templates.TemplateResponse(request, "index.html")
        ```
    """

    @overload
    def __init__(
        self,
        directory: str | PathLike[str] | Sequence[str | PathLike[str]],
        *,
        context_processors: list[Callable[[Request], dict[str, Any]]] | None = None,
    ) -> None: ...

    @overload
    def __init__(
        self,
        *,
        env: jinja2.Environment,
        context_processors: list[Callable[[Request], dict[str, Any]]] | None = None,
    ) -> None: ...

    def __init__(
        self,
        directory: str | PathLike[str] | Sequence[str | PathLike[str]] | None = None,
        *,
        context_processors: list[Callable[[Request], dict[str, Any]]] | None = None,
        env: jinja2.Environment | None = None,
    ) -> None:
        assert bool(directory) ^ bool(env), "either 'directory' or 'env' arguments must be passed"
        self.context_processors = context_processors or []
        if directory is not None:
            loader = jinja2.FileSystemLoader(directory)
            self.env = jinja2.Environment(loader=loader, autoescape=jinja2.select_autoescape())
        elif env is not None:  # pragma: no branch
            self.env = env

        self._setup_env_defaults(self.env)

    def _setup_env_defaults(self, env: jinja2.Environment) -> None:
        @pass_context
        def url_for(
            context: dict[str, Any],
            name: str,
            /,
            **path_params: Any,
        ) -> URL:
            request: Request = context["request"]
            return request.url_for(name, **path_params)

        env.globals.setdefault("url_for", url_for)

    def get_template(self, name: str) -> jinja2.Template:
        return self.env.get_template(name)

    def _prepare_context(self, request: Request, context: dict[str, Any] | None) -> dict[str, Any]:
        context = context or {}
        context.setdefault("request", request)
        for context_processor in self.context_processors:
            context.update(context_processor(request))
        return context

    @overload
    def TemplateResponse(
        self,
        request: Request,
        name: str,
        context: dict[str, Any] | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
        stream: Literal[False] = False,
    ) -> _TemplateResponse: ...

    @overload
    def TemplateResponse(
        self,
        request: Request,
        name: str,
        context: dict[str, Any] | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
        stream: Literal[True] = True,
    ) -> StreamingTemplateResponse: ...

    def TemplateResponse(
        self,
        request: Request,
        name: str,
        context: dict[str, Any] | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
        stream: bool = False,
    ) -> _TemplateResponse | StreamingTemplateResponse:
        """
        Render a template and return an HTML response.

        Args:
            request: The incoming request instance.
            name: The template file name to render.
            context: Variables to pass to the template.
            status_code: HTTP status code for the response.
            headers: Additional headers to include in the response.
            media_type: Media type for the response.
            background: Background task to run after response is sent.
            stream: When True, return a StreamingTemplateResponse that renders
                the template incrementally. Defaults to False, which keeps the
                existing synchronous behavior of fully rendering the template
                before the response is returned.

        Returns:
            An HTML response with the rendered template content.
        """
        context = self._prepare_context(request, context)
        template = self.get_template(name)
        if stream:
            return StreamingTemplateResponse(
                template,
                context,
                status_code=status_code,
                headers=headers,
                media_type=media_type,
                background=background,
            )
        return _TemplateResponse(
            template,
            context,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
            background=background,
        )

    def StreamingTemplateResponse(
        self,
        request: Request,
        name: str,
        context: dict[str, Any] | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
    ) -> StreamingTemplateResponse:
        """
        Render a template incrementally and return a streaming HTML response.

        This is the explicit streaming counterpart of TemplateResponse with
        stream=True. The first chunk is rendered before response headers are
        sent, so early template errors are handled by the application's
        exception handlers; later errors are raised mid-stream.

        Args:
            request: The incoming request instance.
            name: The template file name to render.
            context: Variables to pass to the template.
            status_code: HTTP status code for the response.
            headers: Additional headers to include in the response.
            media_type: Media type for the response.
            background: Background task to run after the stream is sent.

        Returns:
            A StreamingTemplateResponse that yields rendered template chunks.
        """
        context = self._prepare_context(request, context)
        template = self.get_template(name)
        return StreamingTemplateResponse(
            template,
            context,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
            background=background,
        )
