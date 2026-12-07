import asyncio
import io

import pytest

import falcon
from falcon import errors
from falcon import media
from falcon.media.fallback import _AsyncReplayableStream
from falcon.media.fallback import _ReplayableStream
from falcon.media.fallback import _stream_position
from falcon.media.fallback import FallbackHandler


class _Stream:
    def __init__(
        self,
        data,
        *,
        seekable=False,
        tell_error=False,
        seekable_error=False,
        closable=True,
    ):
        self.data = data
        self.pos = 0
        self.close_calls = 0
        self._seekable = seekable
        self._tell_error = tell_error
        self._seekable_error = seekable_error
        self._closable = closable

    def seekable(self):
        if self._seekable_error:
            raise TypeError
        return self._seekable

    def tell(self):
        if self._tell_error:
            raise ValueError
        return self.pos

    def seek(self, pos):
        self.pos = pos

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.data) - self.pos

        chunk = self.data[self.pos : self.pos + size]
        self.pos += len(chunk)
        return chunk

    @property
    def eof(self):
        return self.pos == len(self.data)

    def close(self):
        self.close_calls += 1


class _ReadableOnly:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.data) - self.pos

        chunk = self.data[self.pos : self.pos + size]
        self.pos += len(chunk)
        return chunk


class _AsyncReadableOnly:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    async def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.data) - self.pos

        chunk = self.data[self.pos : self.pos + size]
        self.pos += len(chunk)
        return chunk


class _AsyncStream:
    def __init__(self, data, *, seekable=False):
        self.data = data
        self.pos = 0
        self.close_calls = 0
        self._seekable = seekable

    def seekable(self):
        return self._seekable

    def tell(self):
        return self.pos

    def seek(self, pos):
        self.pos = pos

    async def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.data) - self.pos

        chunk = self.data[self.pos : self.pos + size]
        self.pos += len(chunk)
        return chunk

    @property
    def eof(self):
        return self.pos == len(self.data)

    def close(self):
        self.close_calls += 1


class _Handler(media.BaseHandler):
    def __init__(self, *, result=None, read_size=0, reject=False, malformed=False):
        self.result = result
        self.read_size = read_size
        self.reject = reject
        self.malformed = malformed
        self.calls = 0

    def _check(self):
        if self.malformed:
            raise errors.MediaMalformedError('JSON')
        if self.reject:
            raise errors.MediaHandlerRejected(falcon.MEDIA_JSON)
        return self.result

    def deserialize(self, stream, content_type, content_length):
        self.calls += 1
        stream.read(self.read_size)
        return self._check()

    async def deserialize_async(self, stream, content_type, content_length):
        self.calls += 1
        await stream.read(self.read_size)
        return self._check()


class _ExhaustingHandler(_Handler):
    exhaust_stream = True


class _ExhaustTracker:
    def __init__(self):
        self.exhausted = False

    def exhaust(self):
        self.exhausted = True


class _AsyncExhaustTracker:
    def __init__(self):
        self.exhausted = False

    async def exhaust(self):
        self.exhausted = True


def test_replayable_stream_io_surface():
    stream = _Stream(b'one\ntwo\nthree\n')
    replay = _ReplayableStream(stream, max_pre_read=64)

    assert replay.readable()
    assert not replay.seekable()
    assert not replay.writable()
    assert replay.isatty() is False
    assert replay.tell() == 0
    assert not replay.closed
    assert not replay.eof

    with pytest.raises(OSError, match='file descriptor'):
        replay.fileno()

    assert replay.read(0) == b''
    assert replay.readline() == b'one\n'
    assert replay.readlines(5) == [b'two\n', b'three\n']
    assert replay.readline() == b''
    assert replay.readlines() == []
    assert replay.eof

    replay = _ReplayableStream(_Stream(b'abcdef'), max_pre_read=64)
    assert replay.readline(4) == b'abcd'
    assert replay.readline() == b'ef'


def test_replayable_stream_read_modes_and_rewind():
    stream = _Stream(b'abcdefgh')
    replay = _ReplayableStream(stream, max_pre_read=8)

    assert replay.read(2) == b'ab'
    assert replay.consumed == 2
    assert replay.tell() == 2
    replay.rewind()
    assert replay.consumed == 0
    assert replay.read(2) == b'ab'
    assert replay.read(-1) == b'cdefgh'
    replay.rewind()
    assert replay.read() == b'abcdefgh'
    assert replay.eof


def test_replayable_stream_read_overflow():
    stream = _Stream(b'abcdefgh')
    replay = _ReplayableStream(stream, max_pre_read=4)

    assert replay.read(6) == b'abcdef'
    assert replay.consumed == 6
    assert replay.read(1) == b'g'


def test_replayable_stream_exhaust_and_iteration():
    stream = _Stream(b'one\ntwo')
    replay = _ReplayableStream(stream, max_pre_read=8)

    assert list(replay) == [b'one\n', b'two']
    replay.rewind()
    replay.exhaust()
    assert replay.eof


def test_replayable_stream_closed():
    stream = _Stream(b'abc')
    replay = _ReplayableStream(stream, max_pre_read=8)

    replay.close()
    assert replay.closed
    assert stream.close_calls == 1

    replay.close()
    assert stream.close_calls == 1

    with pytest.raises(ValueError, match='closed file'):
        replay.read()


def test_replayable_stream_without_close():
    replay = _ReplayableStream(_ReadableOnly(b'abc'), max_pre_read=8)
    replay.close()
    assert replay.closed


def test_replayable_stream_eof_checks_buffer_first():
    stream = _Stream(b'abc')
    replay = _ReplayableStream(stream, max_pre_read=8)

    assert replay.read(3) == b'abc'
    replay.rewind()
    assert not replay.eof
    assert replay.read() == b'abc'
    assert replay.eof


def test_async_replayable_stream_io_surface():
    async def _run():
        stream = _AsyncStream(b'abcdefgh')
        replay = _AsyncReplayableStream(stream, max_pre_read=8)

        assert replay.readable()
        assert not replay.seekable()
        assert not replay.writable()
        assert replay.isatty() is False
        assert replay.tell() == 0
        assert not replay.closed
        assert not replay.eof

        with pytest.raises(OSError, match='file descriptor'):
            replay.fileno()

        assert await replay.read(0) == b''
        assert await replay.read(2) == b'ab'
        replay.rewind()
        assert not replay.eof
        assert await replay.read(2) == b'ab'
        assert await replay.read(-1) == b'cdefgh'
        replay.rewind()
        assert await replay.readall() == b'abcdefgh'
        assert replay.eof
        assert await replay.read() == b''

    asyncio.run(_run())


def test_async_replayable_stream_caps_buffer():
    async def _run():
        replay = _AsyncReplayableStream(_AsyncStream(b'abcdef'), max_pre_read=2)

        assert await replay.read(2) == b'ab'
        assert await replay.read(2) == b'cd'
        assert replay.consumed == 4

    asyncio.run(_run())


def test_async_replayable_stream_exhaust_and_iteration():
    async def _run():
        stream = _AsyncStream(b'one two three')
        replay = _AsyncReplayableStream(stream, max_pre_read=8)

        chunks = [chunk async for chunk in replay]
        assert chunks == [b'one two three']
        replay.rewind()
        await replay.exhaust()
        assert replay.eof

    asyncio.run(_run())


def test_async_replayable_stream_closed():
    async def _run():
        stream = _AsyncStream(b'abc')
        replay = _AsyncReplayableStream(stream, max_pre_read=8)

        replay.close()
        assert replay.closed
        assert stream.close_calls == 1

        replay.close()
        assert stream.close_calls == 1

        with pytest.raises(ValueError, match='closed file'):
            await replay.read()

    asyncio.run(_run())


def test_async_replayable_stream_without_close():
    async def _run():
        replay = _AsyncReplayableStream(_AsyncReadableOnly(b'abc'), max_pre_read=8)
        replay.close()
        assert replay.closed

    asyncio.run(_run())


def test_stream_position_variants():
    assert _stream_position(_Stream(b'', seekable=True)) == 0
    assert _stream_position(_Stream(b'', seekable=False)) is None
    assert _stream_position(_Stream(b'', seekable_error=True)) is None
    assert _stream_position(_Stream(b'', seekable=True, tell_error=True)) is None


def test_fallback_handler_construction_variants():
    primary = _Handler(result='one')
    second = _Handler(result='two')
    third = _Handler(result='three')

    assert FallbackHandler([primary, second]).handlers == (primary, second)
    assert FallbackHandler(primary, second).handlers == (primary, second)
    assert FallbackHandler(primary, fallback=second).handlers == (primary, second)
    assert FallbackHandler(primary, fallback=[second, third]).handlers == (
        primary,
        second,
        third,
    )
    assert FallbackHandler(handlers=[primary, second]).handlers == (primary, second)
    assert FallbackHandler(primary, pre_read_limit=0).handlers == (primary,)

    with pytest.raises(ValueError, match='non-negative'):
        FallbackHandler(primary, max_pre_read=-1)

    with pytest.raises(ValueError, match='At least one'):
        FallbackHandler()

    with pytest.raises(TypeError, match='primary must be'):
        FallbackHandler(42)

    with pytest.raises(TypeError, match='BaseHandler'):
        FallbackHandler(primary, third, fallback=[object()])


def test_handlers_add_fallback_variants():
    primary = _Handler(result='one')
    second = _Handler(result='two')
    third = _Handler(result='three')
    handlers = media.Handlers({falcon.MEDIA_JSON: primary}, max_pre_read=4)

    handlers.add_fallback(falcon.MEDIA_JSON, second)
    assert handlers[falcon.MEDIA_JSON].handlers == (primary, second)

    handlers.add_fallback(falcon.MEDIA_JSON, [third])
    assert handlers[falcon.MEDIA_JSON].handlers == (primary, second, third)

    handlers.add_fallback('application/xml', third)
    assert handlers['application/xml'].handlers == (third,)


def test_fallback_handler_serializes_with_primary():
    handler = FallbackHandler(media.JSONHandler(), media.JSONHandler())

    assert handler.serialize({'a': 1}, falcon.MEDIA_JSON) == b'{"a": 1}'
    assert (
        asyncio.run(handler.serialize_async({'a': 1}, falcon.MEDIA_JSON)) == b'{"a": 1}'
    )


def test_fallback_handler_seekable_sync():
    body = b'{"version": 1}'
    probe = _Handler(read_size=8, reject=True)
    fallback = _Handler(result={'version': 1})
    handler = FallbackHandler(probe, fallback, max_pre_read=0)
    stream = io.BytesIO(body)

    assert handler.deserialize(stream, falcon.MEDIA_JSON, len(body)) == {'version': 1}
    assert probe.calls == 1
    assert fallback.calls == 1


def test_fallback_handler_seekable_primary_success_returns_early():
    body = b'{"version": 1}'
    primary = _Handler(result={'version': 1})
    fallback = _Handler(result={'fallback': True})
    handler = FallbackHandler(primary, fallback)

    assert handler.deserialize(io.BytesIO(body), falcon.MEDIA_JSON, len(body)) == {
        'version': 1
    }
    assert fallback.calls == 0


def test_fallback_handler_seekable_parse_error_is_not_retried():
    body = b'{"version": 1}'
    primary = _Handler(malformed=True)
    fallback = _Handler(result={'ok': True})
    handler = FallbackHandler(primary, fallback)

    with pytest.raises(errors.MediaMalformedError):
        handler.deserialize(io.BytesIO(body), falcon.MEDIA_JSON, len(body))

    assert fallback.calls == 0


def test_fallback_handler_seekable_last_handler_rejects():
    body = b'{"version": 1}'
    primary = _Handler(read_size=8, reject=True)
    fallback = _Handler(result=None)
    handler = FallbackHandler(primary, fallback, max_pre_read=0)

    assert handler.deserialize(io.BytesIO(body), falcon.MEDIA_JSON, len(body)) is None


def test_fallback_handler_single_handler_rejects():
    body = b'{"version": 1}'
    handler = FallbackHandler(_Handler(reject=True), max_pre_read=16)

    with pytest.raises(errors.MediaHandlerRejected):
        handler.deserialize(_Stream(body), falcon.MEDIA_JSON, len(body))


def test_fallback_handler_all_rejections_raise_last_one():
    body = b'{"version": 1}'
    first = _Handler(reject=True)
    second = _Handler(reject=True)
    handler = FallbackHandler(first, second, max_pre_read=16)

    with pytest.raises(errors.MediaHandlerRejected):
        handler.deserialize(_Stream(body), falcon.MEDIA_JSON, len(body))

    assert first.calls == 1
    assert second.calls == 1


def test_fallback_handler_async_seekable():
    async def _run():
        body = b'{"version": 1}'
        probe = _Handler(read_size=8, reject=True)
        fallback = _Handler(result={'version': 1})
        handler = FallbackHandler(probe, fallback, max_pre_read=0)
        stream = _AsyncStream(body, seekable=True)

        assert await handler.deserialize_async(
            stream, falcon.MEDIA_JSON, len(body)
        ) == {'version': 1}
        assert probe.calls == 1
        assert fallback.calls == 1

    asyncio.run(_run())


def test_fallback_handler_async_seekable_primary_success_returns_early():
    async def _run():
        body = b'{"version": 1}'
        primary = _Handler(result={'version': 1})
        fallback = _Handler(result={'fallback': True})
        handler = FallbackHandler(primary, fallback)

        assert await handler.deserialize_async(
            _AsyncStream(body, seekable=True), falcon.MEDIA_JSON, len(body)
        ) == {'version': 1}
        assert fallback.calls == 0

    asyncio.run(_run())


def test_fallback_handler_async_seekable_parse_error_is_not_retried():
    async def _run():
        body = b'{"version": 1}'
        primary = _Handler(malformed=True)
        fallback = _Handler(result={'ok': True})
        handler = FallbackHandler(primary, fallback)

        with pytest.raises(errors.MediaMalformedError):
            await handler.deserialize_async(
                _AsyncStream(body, seekable=True), falcon.MEDIA_JSON, len(body)
            )

        assert fallback.calls == 0

    asyncio.run(_run())


def test_fallback_handler_async_all_rejections_raise_last_one():
    async def _run():
        body = b'{"version": 1}'
        first = _Handler(reject=True)
        second = _Handler(reject=True)
        handler = FallbackHandler(first, second, max_pre_read=16)

        with pytest.raises(errors.MediaHandlerRejected):
            await handler.deserialize_async(
                _AsyncStream(body), falcon.MEDIA_JSON, len(body)
            )

        assert first.calls == 1
        assert second.calls == 1

    asyncio.run(_run())


def test_fallback_handler_exhausts_sync_stream():
    handler = _ExhaustingHandler(result='ok')
    fallback = FallbackHandler(handler)
    tracker = _ExhaustTracker()

    fallback._finish_sync(handler, tracker)
    assert tracker.exhausted
    fallback._finish_sync(handler, object())


def test_fallback_handler_exhausts_async_stream():
    async def _run():
        handler = _ExhaustingHandler(result='ok')
        fallback = FallbackHandler(handler)
        tracker = _AsyncExhaustTracker()

        await fallback._finish_async(handler, tracker)
        assert tracker.exhausted
        await fallback._finish_async(handler, object())

    asyncio.run(_run())
