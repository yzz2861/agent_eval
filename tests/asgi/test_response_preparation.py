import json

import pytest

import falcon.asgi
from falcon.asgi.response_plan import ResponsePreparationPlan
from falcon.testing import create_scope


class PreparationFault(Exception):
    """Base class for faults injected by the response preparation fixture."""


class BeforeStartFault(PreparationFault):
    """Raised while preparing the primary response before its start event."""


class AfterFirstChunkFault(PreparationFault):
    """Raised by the primary stream after its first body chunk."""


class DisconnectFault(PreparationFault):
    """Raised by the recorded ASGI send call when the client disconnects."""


class CleanupFault(Exception):
    """Raised by a cleanup callback to verify error isolation."""


class RecordingBook:
    """Collect starts, bodies, handler calls, and cleanup records."""

    def __init__(self):
        self.starts = []
        self.bodies = []
        self.cleanups = []
        self.error_calls = []
        self.ready_marks = []
        self.plans = []
        self.disconnect_sends = 0


class RecordingASGISend:
    """ASGI send substitute that records protocol events and injects faults."""

    def __init__(self, mode, book):
        self.mode = mode
        self.book = book
        self.events = []

    async def __call__(self, event):
        self.events.append(event)
        if event['type'] == 'http.response.start':
            self.book.starts.append(
                {
                    'mode': self.mode,
                    'status': event['status'],
                    'headers': event['headers'],
                }
            )
        elif event['type'] == 'http.response.body':
            self.book.bodies.append(
                {
                    'mode': self.mode,
                    'body': event.get('body', b''),
                    'more_body': event.get('more_body', False),
                }
            )
            if self.mode == 'disconnect' and event.get('body') == b'second':
                self.book.disconnect_sends += 1
                raise DisconnectFault('client disconnected')


async def recording_receive():
    """Return the initial ASGI HTTP request event."""
    return {'type': 'http.request', 'body': b'', 'more_body': False}


class PreparationMarkerMiddleware:
    """Marks the attached plan ready from process_response middleware."""

    def __init__(self, mode, book):
        self.mode = mode
        self.book = book

    async def process_response(self, req, resp, resource, req_succeeded):
        plan = getattr(resp, 'preparation_plan', None)
        if plan is not None:
            plan.mark_ready()
            self.book.ready_marks.append(self.mode)


class MunicipalQueryResource:
    """Simulates the municipal query stream and its legacy fallback plan."""

    def __init__(self, mode, book):
        self.mode = mode
        self.book = book
        self.plan = None

    async def on_get(self, req, resp):
        legacy_response = falcon.asgi.Response(options=resp.options)
        legacy_response.status = falcon.HTTP_503
        legacy_response.set_header('X-Response-Kind', 'legacy-compatible')
        legacy_response.media = {
            'service': 'municipal-query-legacy',
            'mode': self.mode,
            'fallback': True,
        }

        async def release_resource():
            self.book.cleanups.append((self.mode, 'resource-release'))

        async def failing_cleanup():
            self.book.cleanups.append((self.mode, 'cleanup-error'))
            raise CleanupFault(self.mode)

        self.plan = ResponsePreparationPlan(
            fallback=legacy_response,
            cleanup=[release_resource, failing_cleanup],
            name=self.mode,
        )
        resp.preparation_plan = self.plan
        self.book.plans.append(self.plan)

        if self.mode == 'before_start':
            raise BeforeStartFault('upstream preparation failed')

        resp.status = falcon.HTTP_200
        resp.set_header('X-Scenario', self.mode)

        async def query_stream():
            yield b'first'
            if self.mode == 'after_first_chunk':
                raise AfterFirstChunkFault('query stream failed after first chunk')
            yield b'second'

        resp.stream = query_stream()


def build_preparation_app(mode, book):
    """Build an ASGI app with the marker and fault-recording handler."""
    app = falcon.asgi.App(middleware=[PreparationMarkerMiddleware(mode, book)])
    resource = MunicipalQueryResource(mode, book)
    app.add_route('/municipal', resource)

    async def handle_preparation_fault(req, resp, ex, params):
        book.error_calls.append((mode, type(ex).__name__))
        resp.status = falcon.HTTP_500
        resp.media = {'error': type(ex).__name__}

    app.add_error_handler(PreparationFault, handle_preparation_fault)
    return app, resource


def header_value(headers, name):
    """Return a decoded ASGI header value by lowercase name."""
    wanted = name.encode('ascii')
    for header_name, header_value in headers:
        if header_name == wanted:
            return header_value.decode('ascii')
    return None


async def run_preparation_case(mode, book):
    """Run one fault position against a fresh app and recorded ASGI transport."""
    app, resource = build_preparation_app(mode, book)
    scope = create_scope(
        path='/municipal',
        method='GET',
        headers=[('Accept', 'application/json')],
    )
    send = RecordingASGISend(mode, book)
    try:
        await app(scope, recording_receive, send)
    except Exception as ex:
        return resource, send, ex
    return resource, send, None


async def test_three_fault_positions_show_real_commit_and_cleanup():
    book = RecordingBook()
    modes = ('before_start', 'after_first_chunk', 'disconnect')
    results = {}

    for mode in modes:
        results[mode] = await run_preparation_case(mode, book)

    assert book.ready_marks == list(modes)
    assert [start['mode'] for start in book.starts] == list(modes)
    assert len(book.starts) == 3

    before_start = book.starts[0]
    assert before_start['status'] == 503
    assert header_value(before_start['headers'], 'x-response-kind') == (
        'legacy-compatible'
    )
    before_body = next(body for body in book.bodies if body['mode'] == 'before_start')
    assert json.loads(before_body['body']) == {
        'service': 'municipal-query-legacy',
        'mode': 'before_start',
        'fallback': True,
    }

    after_start = book.starts[1]
    assert after_start['status'] == 200
    assert header_value(after_start['headers'], 'x-scenario') == ('after_first_chunk')
    after_bodies = [body for body in book.bodies if body['mode'] == 'after_first_chunk']
    assert [(body['body'], body['more_body']) for body in after_bodies] == [
        (b'first', True)
    ]
    assert isinstance(results['after_first_chunk'][2], AfterFirstChunkFault)

    disconnect_start = book.starts[2]
    assert disconnect_start['status'] == 200
    assert header_value(disconnect_start['headers'], 'x-scenario') == ('disconnect')
    disconnect_bodies = [body for body in book.bodies if body['mode'] == 'disconnect']
    assert [body['body'] for body in disconnect_bodies] == [b'first', b'second']
    assert book.disconnect_sends == 1
    assert isinstance(results['disconnect'][2], DisconnectFault)

    assert book.error_calls == [
        ('before_start', 'BeforeStartFault'),
        ('after_first_chunk', 'AfterFirstChunkFault'),
        ('disconnect', 'DisconnectFault'),
    ]
    assert all(error_name != 'CleanupFault' for _, error_name in book.error_calls)

    assert book.cleanups == [
        ('before_start', 'cleanup-error'),
        ('before_start', 'resource-release'),
        ('after_first_chunk', 'cleanup-error'),
        ('after_first_chunk', 'resource-release'),
        ('disconnect', 'cleanup-error'),
        ('disconnect', 'resource-release'),
    ]
    assert [len(plan.cleanup_errors) for plan in book.plans] == [1, 1, 1]
    assert all(plan.ready for plan in book.plans)
    assert all(plan.committed for plan in book.plans)


async def test_successful_planned_stream_marks_ready_and_cleans_up():
    book = RecordingBook()
    resource, send, error = await run_preparation_case('success', book)

    assert len(book.starts) == 1
    assert book.starts[0]['status'] == 200
    assert error is None
    assert [
        (body['body'], body['more_body'])
        for body in book.bodies
        if body['mode'] == 'success'
    ] == [(b'first', True), (b'second', True), (b'', False)]
    assert book.ready_marks == ['success']
    assert book.cleanups == [
        ('success', 'cleanup-error'),
        ('success', 'resource-release'),
    ]
    assert resource.plan.ready is True
    assert resource.plan.committed is True
    assert resource.plan.should_use_fallback() is False
    assert len(resource.plan.cleanup_errors) == 1


async def test_preparation_plan_state_and_cleanup_isolation():
    cleanup_order = []

    async def first_cleanup():
        cleanup_order.append('first')

    def second_cleanup():
        cleanup_order.append('second')
        raise CleanupFault('cleanup failed')

    plan = ResponsePreparationPlan(
        fallback=falcon.asgi.Response(),
        cleanup=[first_cleanup, second_cleanup, lambda: cleanup_order.append('sync')],
        name='unit',
    )

    assert plan.name == 'unit'
    assert plan.committed is False
    assert plan.ready is False
    assert plan.prepared is False
    assert plan.should_use_fallback() is False

    plan.mark_ready()
    plan.mark_prepared()
    assert plan.ready is True
    assert plan.prepared is True

    fault = BeforeStartFault('unit')
    plan.note_exception(fault)
    assert plan.failed is True
    assert plan.last_exception is fault
    assert plan.should_use_fallback() is True

    plan.mark_committed()
    assert plan.committed is True
    assert plan.should_use_fallback() is False

    await plan.close()
    await plan.close()
    assert cleanup_order == ['sync', 'second', 'first']
    assert len(plan.cleanup_errors) == 1
    assert isinstance(plan.cleanup_errors[0], CleanupFault)

    with pytest.raises(TypeError):
        plan.add_cleanup(None)


async def test_stream_error_helper_sends_precommit_fallback():
    app = falcon.asgi.App()
    req = falcon.testing.create_asgi_req()
    resp = falcon.asgi.Response(options=app.resp_options)
    fallback = falcon.asgi.Response(options=app.resp_options)
    fallback.status = falcon.HTTP_503
    fallback.media = {'fallback': True}
    plan = ResponsePreparationPlan(fallback=fallback)
    resp.preparation_plan = plan
    sent = []

    async def send(message):
        sent.append(message)

    await app._handle_stream_response_error(
        req,
        resp,
        BeforeStartFault('before commit'),
        {},
        send,
        plan,
        False,
    )

    assert sent[0]['type'] == 'http.response.start'
    assert sent[0]['status'] == 503
    assert sent[1]['type'] == 'http.response.body'
    assert json.loads(sent[1]['body']) == {'fallback': True}
    assert plan.cleanup_errors == []


async def test_fallback_sender_without_body_sends_eof():
    app = falcon.asgi.App()
    response = falcon.asgi.Response(options=app.resp_options)
    response.status = falcon.HTTP_204
    sent = []

    async def send(message):
        sent.append(message)

    await app._send_preparation_fallback(response, send)
    assert [message['type'] for message in sent] == [
        'http.response.start',
        'http.response.body',
    ]
    assert sent[1] == {'type': 'http.response.body'}
