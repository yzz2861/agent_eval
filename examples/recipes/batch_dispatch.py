"""Batch-dispatch recipe for reconciling supply plans across routes.

This recipe shows how a supply-plan reconciliation interface can combine
metadata produced by several ``on_*`` responders of a single resource, in
input order, while reusing Falcon's routing, middleware pipeline, and
error handlers for every item of the batch.

Each batch item is dispatched against a fresh request/response pair (and
therefore a fresh business context), while the parent trace ID is
propagated to every child. Routing misses (404) and business failures are
collected independently per item, and every result reports the real
responder suffix, the matched path parameters, and the middleware methods
that participated. If a child responder starts a streaming response, the
executor explicitly does not take over the stream.
"""

from collections.abc import Iterable
import dataclasses
from typing import Any

import falcon
import falcon.testing


@dataclasses.dataclass
class BatchItem:
    """A single batch item, described by an HTTP method and a path.

    Attributes:
        method: HTTP method to dispatch, used to look up the matching
            ``on_*`` responder.
        path: Request path to match against the app's routes.
        query_string: Optional query string, without a leading ``'?'``.
    """

    method: str
    path: str
    query_string: str = ''


@dataclasses.dataclass
class BatchResult:
    """Metadata collected while dispatching a single batch item.

    Attributes:
        index: Position of the item in the input batch.
        method: HTTP method that was dispatched.
        path: Request path that was dispatched.
        status: Final HTTP status string, e.g. ``'200 OK'``. Routing
            misses (404) and business failures are reported here,
            independently of the other items.
        uri_template: URI template of the matched route, if any.
        suffix: Real suffix of the responder that handled the item
            (``''`` for unsuffixed responders).
        params: Path parameters (fields) matched by the router.
        middleware: Labels of the middleware methods that participated
            in dispatching this item, in invocation order.
        trace_id: Trace ID found on the item's business context.
        streaming: Whether the child started a streaming response. Such
            responses are explicitly not taken over by the executor.
        body: Rendered response body, or ``None`` for streaming children.
        stream: The child's untouched stream, or ``None`` when the
            response was not streaming.
        context: The item's business context (a fresh object per item).
    """

    index: int
    method: str
    path: str
    status: str
    uri_template: str | None
    suffix: str
    params: dict[str, Any]
    middleware: list[str]
    trace_id: str | None
    streaming: bool
    body: bytes | None
    stream: Any
    context: Any


class BatchExecutor:
    """Execute a batch of local requests against a single WSGI app.

    The executor mirrors :meth:`falcon.App.__call__` closely enough to
    reuse the app's routing, middleware pipeline, and error handlers, but
    instead of emitting WSGI responses it collects per-item metadata.

    Note:
        This recipe reaches into a few ``App`` internals (the prepared
        middleware stacks, responder lookup, and exception handling)
        because Falcon does not currently expose a public single-request
        dispatch API that also preserves routing metadata.
    """

    def __init__(self, app: falcon.App[falcon.Request, falcon.Response]) -> None:
        self._app = app

    def execute(
        self,
        items: Iterable[BatchItem],
        parent_trace_id: str | None = None,
    ) -> list[BatchResult]:
        """Dispatch `items` in input order and return one result per item.

        Args:
            items: Batch items to dispatch, in the desired output order.
            parent_trace_id: Optional parent trace ID to propagate into
                each item's fresh business context.

        Returns:
            A list of :class:`BatchResult`, in the same order as `items`.
        """
        return [
            self._execute_item(index, item, parent_trace_id)
            for index, item in enumerate(items)
        ]

    def _process_request_middleware(
        self,
        req: falcon.Request,
        resp: falcon.Response,
        participated: list[str],
        dependent_resp_stack: list[Any],
    ) -> None:
        app = self._app
        mw_req_stack = app._middleware[0]

        if app._independent_middleware:
            for process_request in mw_req_stack:
                participated.append(_mw_label(process_request))
                process_request(req, resp)  # type: ignore[operator]
                if resp.complete:
                    break
        else:
            for process_request, process_response in mw_req_stack:  # type: ignore[assignment,misc]
                if process_request and not resp.complete:
                    participated.append(_mw_label(process_request))
                    process_request(req, resp)  # type: ignore[operator]
                if process_response:
                    dependent_resp_stack.insert(0, process_response)

    def _respond(
        self,
        req: falcon.Request,
        resp: falcon.Response,
        resource: Any,
        responder: Any,
        params: dict[str, Any],
        participated: list[str],
    ) -> bool:
        app = self._app

        try:
            if resource:
                for process_resource in app._middleware[1]:
                    participated.append(_mw_label(process_resource))
                    process_resource(req, resp, resource, params)
                    if resp.complete:
                        break

            if not resp.complete and responder is not None:
                responder(req, resp, **params)

            return True
        except Exception as ex:
            if not app._handle_exception(req, resp, ex, params):
                raise

            return False

    def _process_response_middleware(
        self,
        req: falcon.Request,
        resp: falcon.Response,
        resource: Any,
        params: dict[str, Any],
        succeeded: bool,
        participated: list[str],
        dependent_resp_stack: list[Any],
    ) -> None:
        app = self._app
        mw_resp_stack = app._middleware[2]

        for process_response in mw_resp_stack or dependent_resp_stack:
            try:
                participated.append(_mw_label(process_response))
                process_response(req, resp, resource, succeeded)
            except Exception as ex:
                if not app._handle_exception(req, resp, ex, params):
                    raise

                succeeded = False

    def _execute_item(
        self, index: int, item: BatchItem, parent_trace_id: str | None
    ) -> BatchResult:
        app = self._app

        env = falcon.testing.create_environ(
            path=item.path,
            method=item.method,
            query_string=item.query_string,
        )
        req = falcon.Request(env, options=app.req_options)
        resp = falcon.Response(options=app.resp_options)

        # NOTE: Every item gets a fresh business context; only the parent
        #   trace ID is propagated into it.
        if parent_trace_id is not None:
            req.context.trace_id = parent_trace_id

        participated: list[str] = []
        dependent_mw_resp_stack: list[Any] = []
        resource: Any = None
        responder: Any = None
        params: dict[str, Any] = {}
        uri_template: str | None = None
        suffix = ''
        succeeded = False

        try:
            self._process_request_middleware(
                req, resp, participated, dependent_mw_resp_stack
            )

            if not resp.complete:
                responder, params, resource, uri_template = app._get_responder(req)
                suffix = _responder_suffix(responder)
        except Exception as ex:
            if not app._handle_exception(req, resp, ex, params):
                raise
        else:
            succeeded = self._respond(
                req, resp, resource, responder, params, participated
            )

        self._process_response_middleware(
            req,
            resp,
            resource,
            params,
            succeeded,
            participated,
            dependent_mw_resp_stack,
        )

        # NOTE: A child that started a streaming response is explicitly
        #   not taken over; its stream is handed back to the caller
        #   untouched instead of being consumed here.
        stream = resp.stream if resp.stream is not None else getattr(resp, 'sse', None)
        streaming = stream is not None
        body = None if streaming else resp.render_body()

        return BatchResult(
            index=index,
            method=item.method,
            path=item.path,
            status=resp.status,
            uri_template=uri_template,
            suffix=suffix,
            params=dict(params),
            middleware=participated,
            trace_id=getattr(req.context, 'trace_id', None),
            streaming=streaming,
            body=body,
            stream=stream,
            context=req.context,
        )


def _mw_label(method: Any) -> str:
    """Return a ``Component.process_*`` label for a middleware method."""
    component = getattr(method, '__self__', None)
    if component is not None:
        return f'{type(component).__name__}.{method.__name__}'

    return str(getattr(method, '__qualname__', repr(method)))


def _responder_suffix(responder: Any) -> str:
    """Derive the real responder suffix from the responder's name."""
    name = getattr(responder, '__name__', '')
    if name.startswith('on_'):
        return '_'.join(name.split('_')[2:])

    return ''


class SupplyPlanError(Exception):
    """Raised when a supply plan cannot be reconciled."""

    def __init__(self, plan_id: str) -> None:
        super().__init__(f'plan {plan_id!r} failed reconciliation')
        self.plan_id = plan_id


class TraceMiddleware:
    """Stamp the business context so that participation can be traced."""

    def process_request(self, req: falcon.Request, resp: falcon.Response) -> None:
        """Record the visited path in the item's business context."""
        req.context.visited = getattr(req.context, 'visited', []) + [req.path]

    def process_resource(
        self,
        req: falcon.Request,
        resp: falcon.Response,
        resource: object,
        params: dict[str, Any],
    ) -> None:
        """Note that a routed resource was reached for this item."""
        req.context.resource_seen = True

    def process_response(
        self,
        req: falcon.Request,
        resp: falcon.Response,
        resource: object,
        req_succeeded: bool,
    ) -> None:
        """Note the outcome of the item on its business context."""
        req.context.succeeded = req_succeeded


class SupplyPlanResource:
    """A single resource exposing plan metadata via several responders."""

    def on_get(self, req: falcon.Request, resp: falcon.Response, plan_id: str) -> None:
        """Return plan metadata."""
        resp.media = {
            'kind': 'plan',
            'plan_id': plan_id,
            'trace_id': getattr(req.context, 'trace_id', None),
        }

    def on_get_schedule(
        self, req: falcon.Request, resp: falcon.Response, plan_id: str
    ) -> None:
        """Return schedule metadata via a suffixed responder."""
        resp.media = {
            'kind': 'schedule',
            'plan_id': plan_id,
            'entries': ['06:00', '18:00'],
        }

    def on_get_audit(
        self, req: falcon.Request, resp: falcon.Response, plan_id: str
    ) -> None:
        """Raise a business failure for the app's error handler."""
        raise SupplyPlanError(plan_id)

    def on_get_export(
        self, req: falcon.Request, resp: falcon.Response, plan_id: str
    ) -> None:
        """Start a streaming response that the batch must not take over."""
        resp.content_type = falcon.MEDIA_TEXT
        resp.stream = iter(
            [f'plan {plan_id},06:00\n'.encode(), f'plan {plan_id},18:00\n'.encode()]
        )


def handle_supply_plan_error(
    req: falcon.Request,
    resp: falcon.Response,
    ex: SupplyPlanError,
    params: dict[str, Any],
) -> None:
    """Render a supply-plan business failure as an independent result."""
    resp.status = falcon.HTTP_422
    resp.media = {'error': 'reconciliation-failed', 'plan_id': ex.plan_id}


def create_app() -> falcon.App[falcon.Request, falcon.Response]:
    """Create the supply-plan reconciliation demo app."""
    app = falcon.App(middleware=[TraceMiddleware()])

    resource = SupplyPlanResource()
    app.add_route('/supply/plans/{plan_id}', resource)
    app.add_route('/supply/plans/{plan_id}/schedule', resource, suffix='schedule')
    app.add_route('/supply/plans/{plan_id}/audit', resource, suffix='audit')
    app.add_route('/supply/plans/{plan_id}/export', resource, suffix='export')

    app.add_error_handler(SupplyPlanError, handle_supply_plan_error)

    return app


if __name__ == '__main__':
    executor = BatchExecutor(create_app())
    results = executor.execute(
        [
            BatchItem('GET', '/supply/plans/P-100'),
            BatchItem('GET', '/supply/plans/P-200/schedule'),
            BatchItem('GET', '/supply/plans/P-300/audit'),
        ],
        parent_trace_id='trace-0001',
    )
    for result in results:
        print(
            result.index,
            result.method,
            result.path,
            '->',
            result.status,
            f'suffix={result.suffix!r}',
            f'params={result.params!r}',
            f'trace_id={result.trace_id!r}',
            f'body={result.body!r}',
        )
