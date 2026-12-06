import asyncio
import json

import pytest

import falcon
from falcon import media
from falcon import testing


class JSONDocumentReader:
    def __init__(self, stream):
        self._stream = stream
        self._buffer = ''
        self._decoder = json.JSONDecoder()

    async def read(self):
        while True:
            if self._buffer:
                try:
                    document, position = self._decoder.raw_decode(self._buffer)
                except json.JSONDecodeError:
                    pass
                else:
                    self._buffer = self._buffer[position:].lstrip()
                    return document

            chunk = await self._stream.read()
            if chunk:
                self._buffer += chunk.decode()


class SchedulingResource:
    def __init__(self):
        self.second_unblocked = asyncio.Event()
        self.third_unblocked = asyncio.Event()

    async def _process_segment(self, index):
        if index == 1:
            await self.second_unblocked.wait()
        elif index == 2:
            await self.third_unblocked.wait()

        return {'index': index, 'status': 'completed'}

    async def on_get(self, req, resp):
        segment_tasks = {
            index: asyncio.create_task(self._process_segment(index))
            for index in range(3)
        }

        async def emit_results():
            pending = set(segment_tasks.values())
            try:
                while pending:
                    completed, pending = await asyncio.wait(
                        pending, return_when=asyncio.FIRST_COMPLETED
                    )
                    for task in completed:
                        index = next(
                            position
                            for position, candidate in segment_tasks.items()
                            if candidate is task
                        )
                        try:
                            result = await task
                        except ValueError as ex:
                            yield {'index': index, 'error': str(ex)}
                        else:
                            yield result
            finally:
                for task in segment_tasks.values():
                    task.cancel()
                await asyncio.gather(*segment_tasks.values(), return_exceptions=True)

        resp.media_stream = emit_results()


def test_media_stream_preserves_business_positions_out_of_order():
    resource = SchedulingResource()
    app = falcon.asgi.App()
    app.add_route('/schedule', resource)

    async def test_stream():
        async with testing.ASGIConductor(app) as conductor:
            async with conductor.simulate_get_stream('/schedule') as result:
                assert result.content_type == falcon.MEDIA_JSON
                reader = JSONDocumentReader(result.stream)
                first = await reader.read()
                resource.third_unblocked.set()
                third = await reader.read()

                assert first == {'index': 0, 'status': 'completed'}
                assert third == {'index': 2, 'status': 'completed'}

                resource.second_unblocked.set()
                second = await reader.read()
                assert second == {'index': 1, 'status': 'completed'}

    falcon.async_to_sync(test_stream)


def test_media_stream_returns_rejected_item_in_its_position():
    resource = SchedulingResource()

    async def reject_second_segment(index):
        if index == 1:
            raise ValueError('segment is not schedulable')
        await asyncio.sleep(0)
        return {'index': index, 'status': 'completed'}

    resource._process_segment = reject_second_segment
    app = falcon.asgi.App()
    app.add_route('/schedule', resource)

    async def test_rejection():
        async with testing.ASGIConductor(app) as conductor:
            async with conductor.simulate_get_stream('/schedule') as result:
                reader = JSONDocumentReader(result.stream)
                documents = [await reader.read() for _ in range(3)]

        documents.sort(key=lambda document: document['index'])
        assert documents == [
            {'index': 0, 'status': 'completed'},
            {'index': 1, 'error': 'segment is not schedulable'},
            {'index': 2, 'status': 'completed'},
        ]

    falcon.async_to_sync(test_rejection)


def test_media_stream_uses_async_media_handler():
    class AsyncJSONHandler(media.BaseHandler):
        async def serialize_async(self, media_item, content_type):
            await asyncio.sleep(0)
            return json.dumps(media_item).encode()

    class Resource:
        async def on_get(self, req, resp):
            async def items():
                yield {'index': 0}
                yield {'index': 1}

            resp.content_type = 'application/x-async-json'
            resp.media_stream = items()

    app = falcon.asgi.App()
    app.resp_options.media_handlers['application/x-async-json'] = AsyncJSONHandler()
    app.add_route('/', Resource())

    async def test_handler():
        async with testing.ASGIConductor(app) as conductor:
            async with conductor.simulate_get_stream('/') as result:
                reader = JSONDocumentReader(result.stream)
                assert await reader.read() == {'index': 0}
                assert await reader.read() == {'index': 1}

    falcon.async_to_sync(test_handler)


def test_media_stream_uses_sync_media_handler():
    class SyncJSONHandler(media.BaseHandler):
        def serialize(self, media_item, content_type):
            return json.dumps(media_item).encode()

    class Resource:
        async def on_get(self, req, resp):
            async def items():
                yield {'index': 0}

            resp.content_type = 'application/x-sync-json'
            resp.media_stream = items()

    app = falcon.asgi.App()
    app.resp_options.media_handlers['application/x-sync-json'] = SyncJSONHandler()
    app.add_route('/', Resource())

    async def test_handler():
        async with testing.ASGIConductor(app) as conductor:
            async with conductor.simulate_get_stream('/') as result:
                reader = JSONDocumentReader(result.stream)
                assert await reader.read() == {'index': 0}

    falcon.async_to_sync(test_handler)


def test_media_stream_reports_media_handler_error():
    class FailingHandler(media.BaseHandler):
        def serialize(self, media_item, content_type):
            raise ValueError('media item is not serializable')

    class Resource:
        async def on_get(self, req, resp):
            async def items():
                yield {'index': 0}

            resp.content_type = 'application/x-failing'
            resp.media_stream = items()

    app = falcon.asgi.App()
    app.resp_options.media_handlers['application/x-failing'] = FailingHandler()
    app.add_route('/', Resource())

    async def test_error():
        with pytest.raises(ValueError, match='media item is not serializable'):
            async with testing.ASGIConductor(app) as conductor:
                async with conductor.simulate_get_stream('/'):
                    await asyncio.sleep(0.01)

    falcon.async_to_sync(test_error)


def test_media_stream_cancels_child_tasks_on_disconnect():
    child_started = asyncio.Event()
    child_cancelled = asyncio.Event()
    generator_closed = asyncio.Event()

    class Resource:
        async def on_get(self, req, resp):
            async def child_task():
                child_started.set()
                try:
                    await asyncio.Future()
                except asyncio.CancelledError:
                    child_cancelled.set()
                    raise

            async def items():
                task = asyncio.create_task(child_task())
                try:
                    await child_started.wait()
                    yield {'index': 0, 'status': 'ready'}
                    await task
                finally:
                    if not task.done():
                        task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                    generator_closed.set()

            resp.media_stream = items()

    app = falcon.asgi.App()
    app.add_route('/', Resource())

    async def test_disconnect():
        async with testing.ASGIConductor(app) as conductor:
            async with conductor.simulate_get_stream('/') as result:
                reader = JSONDocumentReader(result.stream)
                assert await reader.read() == {
                    'index': 0,
                    'status': 'ready',
                }

        assert generator_closed.is_set()
        assert child_cancelled.is_set()

    falcon.async_to_sync(test_disconnect)


def test_media_stream_closes_custom_iterator_on_disconnect():
    closed = asyncio.Event()

    class MediaIterator:
        def __aiter__(self):
            return self

        async def __anext__(self):
            await asyncio.sleep(0)
            return {'index': 0}

        async def aclose(self):
            closed.set()

    class Resource:
        async def on_get(self, req, resp):
            resp.media_stream = MediaIterator()

    app = falcon.asgi.App()
    app.add_route('/', Resource())

    async def test_disconnect():
        async with testing.ASGIConductor(app) as conductor:
            async with conductor.simulate_get_stream('/') as result:
                reader = JSONDocumentReader(result.stream)
                assert await reader.read() == {'index': 0}

        assert closed.is_set()

    falcon.async_to_sync(test_disconnect)


def test_media_stream_accepts_iterator_without_aclose():
    class MediaIterator:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise StopAsyncIteration

    class Resource:
        async def on_get(self, req, resp):
            resp.media_stream = MediaIterator()

    app = falcon.asgi.App()
    app.add_route('/', Resource())

    result = testing.simulate_get(app, '/')
    assert result.status == falcon.HTTP_200
    assert result.content == b''


def test_media_stream_rejects_async_generator_function():
    async def items():
        yield {}

    response = falcon.asgi.Response(options=falcon.ResponseOptions())

    try:
        response.media_stream = items
    except TypeError as ex:
        assert str(ex) == (
            'Response.media_stream must be an async iterable, not an async '
            'generator function. Obtain an iterator by calling the function '
            'first.'
        )
    else:
        raise AssertionError('expected TypeError')


def test_media_stream_accepts_none():
    response = falcon.asgi.Response(options=falcon.ResponseOptions())

    response.media_stream = None

    assert response.media_stream is None


def test_media_takes_precedence_over_media_stream():
    class Resource:
        async def on_get(self, req, resp):
            async def items():
                yield {'streamed': True}

            resp.media = {'streamed': False}
            resp.media_stream = items()

    app = falcon.asgi.App()
    app.add_route('/', Resource())

    result = testing.simulate_get(app, '/')
    assert result.json == {'streamed': False}


def test_media_stream_takes_precedence_over_byte_stream():
    class Resource:
        async def on_get(self, req, resp):
            async def bytes_stream():
                yield b'raw-bytes'

            async def items():
                yield {'streamed': True}

            resp.stream = bytes_stream()
            resp.media_stream = items()

    app = falcon.asgi.App()
    app.add_route('/', Resource())

    async def test_precedence():
        async with testing.ASGIConductor(app) as conductor:
            async with conductor.simulate_get_stream('/') as result:
                reader = JSONDocumentReader(result.stream)
                assert await reader.read() == {'streamed': True}

    falcon.async_to_sync(test_precedence)
