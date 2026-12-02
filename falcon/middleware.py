from __future__ import annotations

from collections.abc import Iterable
from enum import Enum
from typing import Literal, TYPE_CHECKING

from ._typing import _AReqT
from ._typing import _ARespT
from ._typing import UniversalMiddlewareWithProcessResponse
from .util import structures

if TYPE_CHECKING:
    from .asgi.request import Request as AsgiRequest
    from .asgi.response import Response as AsgiResponse
    from .request import Request
    from .response import Response


class MiddlewareStage(str, Enum):
    """Request-processing stages observed by middleware."""

    REQUEST = 'process_request'
    RESOURCE = 'process_resource'
    RESPONDER = 'responder'
    RESPONSE = 'process_response'


class MiddlewareEvent:
    """A record of a single middleware or responder invocation."""

    __slots__ = ('component', 'details', 'exception', 'method', 'stage', 'succeeded')

    def __init__(
        self,
        stage: str,
        component: object | None = None,
        method: str | None = None,
    ) -> None:
        self.stage = stage
        self.component = component
        self.method = method
        self.succeeded: bool | None = None
        self.exception: Exception | None = None
        self.details: dict[str, object] = {}

    @property
    def phase(self) -> str:
        """Short name of the stage (request, resource, responder, response)."""

        if self.stage == 'responder':
            return 'responder'
        return self.stage.removeprefix('process_')

    def __repr__(self) -> str:
        return (
            f'{type(self).__name__}(stage={self.stage!r}, '
            f'component={self.component!r}, succeeded={self.succeeded!r})'
        )


class MiddlewareContext(structures.Context):
    """Per-request stage context shared by context-aware middleware.

    Middleware methods may opt in to receiving this object by declaring an
    additional ``context`` parameter. The same instance is passed through the
    request, resource, responder, and response stages, allowing middleware to
    propagate records while unwinding the response stack.

    Attributes:
        request: The request currently being processed.
        response: The response currently being produced.
        records (dict): Arbitrary user data shared across middleware stages.
        events (list): Chronological ``MiddlewareEvent`` records maintained by
            the framework.
        stage (str): The current processing stage.
        routed (bool): ``True`` once routing has completed.
        resource: The routed resource, if any.
        params (dict): Route parameters, if any.
        uri_template (str): The matched URI template, if any.
        responder_called (bool): ``True`` once the routed responder has been
            invoked, regardless of whether it succeeded.
        responder_ran (bool): Alias for :attr:`responder_called`.
        responder_succeeded (bool): ``True`` if the responder returned
            normally.
        response_started (bool): ``True`` while response middleware is running.
        cleanup_errors (list): Exceptions raised by response middleware.
    """

    def __init__(self, req: object | None = None, resp: object | None = None) -> None:
        self.request = req
        self.response = resp
        self.records: dict[str, object] = {}
        self.events: list[MiddlewareEvent] = []
        self.stage: str | None = None
        self.phase: str | None = None
        self.routed = False
        self.resource: object | None = None
        self.params: dict[str, object] = {}
        self.uri_template: str | None = None
        self.responder_called = False
        self.responder_started = False
        self.responder_ran = False
        self.responder_completed = False
        self.responder_succeeded = False
        self.responder_failed = False
        self.response_started = False
        self.response_completed = False
        self.cleanup_started = False
        self.cleanup_completed = False
        self.cleanup_errors: list[Exception] = []
        self.errors: list[Exception] = []
        self.exception: Exception | None = None
        self.req_succeeded = False
        self.complete = False

    def record(self, key: str, value: object | None = None) -> object | None:
        """Store a value in :attr:`records` and return it."""

        self.records[key] = value
        return value

    @property
    def data(self) -> dict[str, object]:
        """Alias for :attr:`records`."""

        return self.records

    @data.setter
    def data(self, value: dict[str, object]) -> None:
        self.records = value

    @property
    def responder_invoked(self) -> bool:
        """Alias for :attr:`responder_called`."""

        return self.responder_called

    @property
    def route(self) -> str | None:
        """Alias for :attr:`uri_template`."""

        return self.uri_template

    @route.setter
    def route(self, value: str | None) -> None:
        self.uri_template = value

    def _attach(self, req: object, resp: object) -> None:
        """Expose this context on the request and response objects."""

        self.request = req
        self.response = resp

        for obj in (req, resp):
            for name in (
                'middleware_context',
                'middleware_state',
                'mw_context',
                'stage_context',
            ):
                _set_if_absent(obj, name, self)

            context = getattr(obj, 'context', None)
            if context is not None:
                _set_if_absent(context, 'middleware', self)
                _set_if_absent(context, 'middleware_context', self)
                _set_if_absent(context, 'mw_context', self)
                _set_if_absent(context, 'stage_context', self)

    def log(
        self,
        stage: str,
        component: object | None = None,
        **details: object,
    ) -> MiddlewareEvent:
        """Append a custom event to the chronological event log."""

        event = MiddlewareEvent(stage, component)
        event.details.update(details)
        self.events.append(event)
        return event

    def _begin(self, stage: str, method: object) -> MiddlewareEvent:
        component = getattr(method, '_falcon_middleware_owner', None)
        method_name = getattr(method, '_falcon_middleware_method', None)

        if component is None:
            wrapped = getattr(method, '__wrapped__', method)
            component = getattr(wrapped, '__self__', None)

        if method_name is None:
            method_name = getattr(method, '__name__', None)

        event = MiddlewareEvent(stage, component, method_name)
        self.events.append(event)
        self.stage = stage
        self.phase = event.phase

        return event

    @staticmethod
    def _end(event: MiddlewareEvent, exception: Exception | None = None) -> None:
        event.exception = exception
        event.succeeded = exception is None

    def _route_completed(
        self,
        resource: object | None,
        params: dict[str, object],
        uri_template: str | None,
    ) -> None:
        self.routed = True
        self.resource = resource
        self.params = params
        self.uri_template = uri_template

    def _responder_begin(self, responder: object) -> MiddlewareEvent:
        event = self._begin(MiddlewareStage.RESPONDER.value, responder)
        self.responder_called = True
        self.responder_started = True
        self.responder_ran = True

        return event

    def _responder_end(
        self, event: MiddlewareEvent, exception: Exception | None = None
    ) -> None:
        self._end(event, exception)

        if exception is None:
            self.responder_completed = True
            self.responder_succeeded = True
            self.req_succeeded = True
        else:
            self.responder_failed = True
            self.exception = exception
            self.errors.append(exception)

    def _cleanup_error(self, exception: Exception) -> None:
        self.req_succeeded = False
        if self.exception is None:
            self.exception = exception
        self.cleanup_errors.append(exception)
        self.errors.append(exception)


# NOTE: The aliases make the opt-in concept easier to discover for middleware
#   authors coming from frameworks that use a different term for this object.
StageContext = MiddlewareContext
MiddlewareStageContext = MiddlewareContext
RequestStageContext = MiddlewareContext
MiddlewarePhase = MiddlewareStage
Stage = MiddlewareStage


def _set_if_absent(container: object, name: str, value: object) -> None:
    try:
        if hasattr(container, name):
            return
    except Exception:
        pass

    try:
        setattr(container, name, value)
    except (AttributeError, TypeError):
        try:
            container[name] = value  # type: ignore[index]
        except (KeyError, TypeError):
            pass


class CORSMiddleware(UniversalMiddlewareWithProcessResponse[_AReqT, _ARespT]):
    """CORS Middleware.

    This middleware provides a simple out-of-the box CORS policy, including handling
    of preflighted requests from the browser.

    See also:

    * https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS
    * https://www.w3.org/TR/cors/#resource-processing-model

    Note:
        Falcon will automatically add OPTIONS responders if they are missing from the
        responder instances added to the routes. When providing a custom ``on_options``
        method, the ``Allow`` headers in the response should be set to the allowed
        method values. If the ``Allow`` header is missing from the response,
        this middleware will deny the preflight request.

        This is also valid when using a sink function.

    Keyword Arguments:
        allow_origins (Union[str, Iterable[str]]): List of origins to allow (case
            sensitive). The string ``'*'`` acts as a wildcard, matching every origin.
            (default ``'*'``).
        expose_headers (Optional[Union[str, Iterable[str]]]): List of additional
            response headers to expose via the ``Access-Control-Expose-Headers``
            header. These headers are in addition to the CORS-safelisted ones:
            ``Cache-Control``, ``Content-Language``, ``Content-Length``,
            ``Content-Type``, ``Expires``, ``Last-Modified``, ``Pragma``.
            (default ``None``).

            See also:
            https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Expose-Headers
        allow_credentials (Optional[Union[str, Iterable[str]]]): List of origins
            (case sensitive) for which to allow credentials via the
            ``Access-Control-Allow-Credentials`` header.
            The string ``'*'`` acts as a wildcard, matching every allowed origin,
            while ``None`` disallows all origins. This parameter takes effect only
            if the origin is allowed by the ``allow_origins`` argument.
            (default ``None``).
        allow_private_network (bool):
            If ``True``, the server includes the
            ``Access-Control-Allow-Private-Network`` header in responses to
            CORS preflight (OPTIONS) requests. This indicates that the resource is
            willing to respond to requests from less-public IP address spaces
            (e.g., from public site to private device).
            (default ``False``).

            See also:
            https://wicg.github.io/private-network-access/#private-network-request-heading
    """

    allow_origins: Literal['*'] | frozenset[str]

    def __init__(
        self,
        allow_origins: str | Iterable[str] = '*',
        expose_headers: str | Iterable[str] | None = None,
        allow_credentials: str | Iterable[str] | None = None,
        allow_private_network: bool = False,
    ):
        if allow_origins == '*':
            self.allow_origins = '*'
        else:
            if isinstance(allow_origins, str):
                allow_origins = [allow_origins]
            self.allow_origins = frozenset(allow_origins)
            if '*' in self.allow_origins:
                raise ValueError(
                    'The wildcard string "*" may only be passed to allow_origins as a '
                    'string literal, not inside an iterable.'
                )

        if expose_headers is not None and not isinstance(expose_headers, str):
            expose_headers = ', '.join(expose_headers)
        self.expose_headers = expose_headers

        if allow_credentials is None:
            allow_credentials = frozenset()
        elif allow_credentials != '*':
            if isinstance(allow_credentials, str):
                allow_credentials = [allow_credentials]
            allow_credentials = frozenset(allow_credentials)
            if '*' in allow_credentials:
                raise ValueError(
                    'The wildcard string "*" may only be passed to allow_credentials '
                    'as a string literal, not inside an iterable.'
                )
        self.allow_credentials = allow_credentials
        self.allow_private_network = allow_private_network

    def process_response(
        self, req: Request, resp: Response, resource: object, req_succeeded: bool
    ) -> None:
        """Implement the CORS policy for all routes.

        This middleware provides a simple out-of-the box CORS policy,
        including handling of preflighted requests from the browser.

        See also: https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS

        See also: https://www.w3.org/TR/cors/#resource-processing-model
        """

        origin = req.get_header('Origin')
        if origin is None:
            return

        if self.allow_origins != '*' and origin not in self.allow_origins:
            return

        if resp.get_header('Access-Control-Allow-Origin') is None:
            set_origin = '*' if self.allow_origins == '*' else origin
            if self.allow_credentials == '*' or origin in self.allow_credentials:
                set_origin = origin
                resp.set_header('Access-Control-Allow-Credentials', 'true')
            resp.set_header('Access-Control-Allow-Origin', set_origin)

        if self.expose_headers:
            resp.set_header('Access-Control-Expose-Headers', self.expose_headers)

        if (
            req_succeeded
            and req.method == 'OPTIONS'
            and req.get_header('Access-Control-Request-Method')
        ):
            # NOTE(kgriffs): This is a CORS preflight request. Patch the
            #   response accordingly.

            allow = resp.get_header('Allow')
            resp.delete_header('Allow')

            allow_headers = req.get_header(
                'Access-Control-Request-Headers', default='*'
            )

            if allow is None:
                # there is no allow set, remove all access control headers
                resp.delete_header('Access-Control-Allow-Methods')
                resp.delete_header('Access-Control-Allow-Headers')
                resp.delete_header('Access-Control-Max-Age')
                resp.delete_header('Access-Control-Expose-Headers')
                resp.delete_header('Access-Control-Allow-Origin')
            else:
                resp.set_header('Access-Control-Allow-Methods', allow)
                resp.set_header('Access-Control-Allow-Headers', allow_headers)
                resp.set_header('Access-Control-Max-Age', '86400')  # 24 hours

            if self.allow_private_network and (
                req.get_header('Access-Control-Request-Private-Network') == 'true'
            ):
                resp.set_header('Access-Control-Allow-Private-Network', 'true')

    async def process_response_async(
        self,
        req: AsgiRequest,
        resp: AsgiResponse,
        resource: object,
        req_succeeded: bool,
    ) -> None:
        self.process_response(req, resp, resource, req_succeeded)
