import pytest

import falcon
from falcon import testing


class CustomBaseException(Exception):
    pass


class CustomException(CustomBaseException):
    pass


class OtherException(Exception):
    pass


def _raising_stream(error, chunks=(b'chunk1\n', b'chunk2\n')):
    def stream():
        yield from chunks

        raise error

    return stream()


def _raising_stream_async(error, chunks=(b'chunk1\n', b'chunk2\n')):
    async def stream():
        for chunk in chunks:
            yield chunk

        raise error

    return stream()


class RaisingReader:
    def __init__(self, error):
        self.error = error
        self.closed = False

    def read(self, size=-1):
        raise self.error

    def close(self):
        self.closed = True


class RaisingReaderAsync:
    def __init__(self, error):
        self.error = error
        self.closed = False

    async def read(self, size=-1):
        raise self.error

    async def close(self):
        self.closed = True


class StreamResource:
    def __init__(self, error, asgi, filelike=False):
        self.error = error
        self.asgi = asgi
        self.filelike = filelike
        self.stream = None

    def _make_stream(self):
        if self.filelike:
            self.stream = (
                RaisingReaderAsync(self.error)
                if self.asgi
                else RaisingReader(self.error)
            )
        else:
            self.stream = (
                _raising_stream_async(self.error)
                if self.asgi
                else _raising_stream(self.error)
            )
        return self.stream

    def on_get(self, req, resp):
        resp.status = falcon.HTTP_200
        resp.content_type = 'text/plain'
        resp.stream = self._make_stream()

    async def on_get_async(self, req, resp):
        self.on_get(req, resp)


class ErrorRecorder:
    def __init__(self):
        self.calls = []

    def handler(self, req, resp, ex, params):
        self.calls.append(ex)
        # NOTE: The response has already started, so this must not result
        #   in a second status line being emitted.
        resp.status = falcon.HTTP_500
        resp.text = 'should not be sent'

    async def handler_async(self, req, resp, ex, params):
        self.handler(req, resp, ex, params)

    def get_handler(self, asgi):
        return self.handler_async if asgi else self.handler


@pytest.fixture
def app(asgi, util):
    return util.create_app(asgi)


@pytest.fixture
def client(app):
    return testing.TestClient(app)


def test_stream_error_routed_to_handler(asgi, app, client):
    error = CustomException('stream broke')
    resource = StreamResource(error, asgi)
    app.add_route('/stream', resource)

    recorder = ErrorRecorder()
    app.add_error_handler(CustomException, recorder.get_handler(asgi))

    result = client.simulate_get('/stream')

    assert result.status_code == 200
    assert result.content == b'chunk1\nchunk2\n'
    assert recorder.calls == [error]


def test_stream_error_routed_to_handler_filelike(asgi, app, client):
    error = CustomException('read broke')
    resource = StreamResource(error, asgi, filelike=True)
    app.add_route('/stream', resource)

    recorder = ErrorRecorder()
    app.add_error_handler(CustomException, recorder.get_handler(asgi))

    result = client.simulate_get('/stream')

    assert result.status_code == 200
    assert not result.content
    assert recorder.calls == [error]
    assert resource.stream.closed


def test_stream_error_most_specific_handler_settles(asgi, app, client):
    error = CustomException('stream broke')
    resource = StreamResource(error, asgi)
    app.add_route('/stream', resource)

    calls = []

    def base_handler(req, resp, ex, params):
        calls.append('base')

    def specific_handler(req, resp, ex, params):
        calls.append('specific')

    async def base_handler_async(req, resp, ex, params):
        base_handler(req, resp, ex, params)

    async def specific_handler_async(req, resp, ex, params):
        specific_handler(req, resp, ex, params)

    # NOTE: Both handlers declare support for the raised error type; the
    #   most specific one must settle it, in the same order for both the
    #   WSGI and the ASGI flavor of the app.
    app.add_error_handler(
        CustomBaseException, base_handler_async if asgi else base_handler
    )
    app.add_error_handler(
        CustomException, specific_handler_async if asgi else specific_handler
    )

    result = client.simulate_get('/stream')

    assert result.status_code == 200
    assert calls == ['specific']


def test_stream_error_last_registered_handler_settles(asgi, app, client):
    error = CustomException('stream broke')
    resource = StreamResource(error, asgi)
    app.add_route('/stream', resource)

    calls = []

    def first_handler(req, resp, ex, params):
        calls.append('first')

    def second_handler(req, resp, ex, params):
        calls.append('second')

    async def first_handler_async(req, resp, ex, params):
        first_handler(req, resp, ex, params)

    async def second_handler_async(req, resp, ex, params):
        second_handler(req, resp, ex, params)

    # NOTE: Registering another handler for the same error type replaces
    #   the previous one, so the last registered handler settles the error.
    app.add_error_handler(
        CustomException, first_handler_async if asgi else first_handler
    )
    app.add_error_handler(
        CustomException, second_handler_async if asgi else second_handler
    )

    result = client.simulate_get('/stream')

    assert result.status_code == 200
    assert calls == ['second']


def test_stream_error_reported(asgi, app, client):
    error = CustomException('stream broke')
    resource = StreamResource(error, asgi)
    app.add_route('/stream', resource)

    log = []
    app.set_error_reporter(
        lambda req, ex, params, handled: log.append((type(ex), handled))
    )

    result = client.simulate_get('/stream')

    assert result.status_code == 200
    assert log == [(CustomException, True)]


def test_stream_error_unhandled_reraised(asgi, app, client):
    error = CustomException('stream broke')
    resource = StreamResource(error, asgi)
    app.add_route('/stream', resource)

    app._error_handlers.clear()

    with pytest.raises(CustomException):
        client.simulate_get('/stream')


def test_stream_error_handler_raises(asgi, app, client):
    error = CustomException('stream broke')
    resource = StreamResource(error, asgi)
    app.add_route('/stream', resource)

    secondary = OtherException('handler broke')

    def bad_handler(req, resp, ex, params):
        raise secondary

    async def bad_handler_async(req, resp, ex, params):
        bad_handler(req, resp, ex, params)

    app.add_error_handler(CustomException, bad_handler_async if asgi else bad_handler)

    log = []
    app.set_error_reporter(
        lambda req, ex, params, handled: log.append((type(ex), handled))
    )

    with pytest.raises(OtherException):
        client.simulate_get('/stream')

    # NOTE: Both the original error and the secondary exception raised by
    #   the handler are recorded, in the order they were raised.
    assert log == [(CustomException, False), (OtherException, False)]


def test_stream_error_not_routed_when_file_wrapper_used(asgi, app, client):
    if asgi:
        pytest.skip('wsgi.file_wrapper only applies to WSGI')

    error = CustomException('read broke')
    resource = StreamResource(error, asgi, filelike=True)
    app.add_route('/stream', resource)

    recorder = ErrorRecorder()
    app.add_error_handler(CustomException, recorder.handler)

    def file_wrapper(stream, block_size):
        return iter(lambda: stream.read(block_size), b'')

    with pytest.raises(CustomException):
        client.simulate_get('/stream', file_wrapper=file_wrapper)

    assert recorder.calls == []


def test_stream_error_routed_with_file_wrapper_and_generator(asgi, app, client):
    if asgi:
        pytest.skip('wsgi.file_wrapper only applies to WSGI')

    error = CustomException('stream broke')
    resource = StreamResource(error, asgi)
    app.add_route('/stream', resource)

    recorder = ErrorRecorder()
    app.add_error_handler(CustomException, recorder.handler)

    def file_wrapper(stream, block_size):
        return iter(lambda: stream.read(block_size), b'')

    result = client.simulate_get('/stream', file_wrapper=file_wrapper)

    assert result.status_code == 200
    assert result.content == b'chunk1\nchunk2\n'
    assert recorder.calls == [error]


class TestSSEStreamErrorHandling:
    @pytest.fixture
    def sse_client(self, asgi, util):
        if not asgi:
            pytest.skip('SSE is only supported by the ASGI app')

        app = util.create_app(asgi)
        return testing.TestClient(app)

    def add_sse_route(self, app, error):
        class SSEResource:
            async def on_get(self, req, resp):
                async def emitter():
                    yield falcon.asgi.SSEvent(text='event1')

                    raise error

                resp.sse = emitter()

        app.add_route('/sse', SSEResource())

    def test_sse_error_routed_to_handler(self, sse_client):
        error = CustomException('sse broke')
        self.add_sse_route(sse_client.app, error)

        recorder = ErrorRecorder()
        sse_client.app.add_error_handler(CustomException, recorder.handler_async)

        result = sse_client.simulate_get('/sse')

        assert result.status_code == 200
        assert result.text == 'data: event1\n\n'
        assert recorder.calls == [error]

    def test_sse_error_unhandled_reraised(self, sse_client):
        error = CustomException('sse broke')
        self.add_sse_route(sse_client.app, error)

        sse_client.app._error_handlers.clear()

        with pytest.raises(CustomException):
            sse_client.simulate_get('/sse')
