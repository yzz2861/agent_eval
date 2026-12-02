import asyncio
from types import SimpleNamespace
from unittest import mock

import pytest

from aiohttp.client import ClientSession
from aiohttp.client_proto import ResponseHandler
from aiohttp.helpers import DEFAULT_CHUNK_SIZE
from aiohttp.http_writer import StreamWriter
from aiohttp.streams import RateLimit, RateLimiter, StreamReader


class ManualClock:
    """A clock that only moves when the test turns it."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_reader(limiter: RateLimiter | None = None) -> StreamReader:
    return StreamReader(
        mock.Mock(_reading_paused=False),
        DEFAULT_CHUNK_SIZE,
        loop=asyncio.get_running_loop(),
        rate_limiter=limiter,
    )


def make_limiter(
    clock: ManualClock,
    *,
    rate: float,
    burst: float | None = None,
    events: list[tuple[str, int]] | None = None,
) -> RateLimiter:
    return RateLimiter(
        rate,
        burst=burst,
        clock=clock,
        loop=asyncio.get_running_loop(),
        on_event=(
            None if events is None else lambda kind, size: events.append((kind, size))
        ),
    )


def test_rate_limit_validation() -> None:
    with pytest.raises(ValueError):
        RateLimit(-1)
    with pytest.raises(ValueError):
        RateLimit(10, burst=-1)
    with pytest.raises(TypeError):
        RateLimit(10, clock=object())  # type: ignore[arg-type]
    assert RateLimit(0).make_limiter() is None
    assert RateLimit(10, burst=5).make_limiter() is not None


async def test_wait_release_and_cancel_order() -> None:
    clock = ManualClock()
    events: list[tuple[str, int]] = []
    limiter = make_limiter(clock, rate=1, burst=1, events=events)

    await limiter.acquire(1)
    assert events == [("release", 1)]

    first = asyncio.create_task(limiter.acquire(1))
    second = asyncio.create_task(limiter.acquire(1))
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert events == [("release", 1), ("wait", 1), ("wait", 1)]
    assert limiter.pending == 2

    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert events == [
        ("release", 1),
        ("wait", 1),
        ("wait", 1),
        ("cancel", 1),
    ]
    assert limiter.pending == 1

    clock.advance(1)
    limiter.notify()
    await second
    assert events == [
        ("release", 1),
        ("wait", 1),
        ("wait", 1),
        ("cancel", 1),
        ("release", 1),
    ]
    print(events)


async def test_event_gates_show_wait_then_release() -> None:
    clock = ManualClock()
    events: list[tuple[str, int]] = []
    waiting = asyncio.Event()
    released = asyncio.Event()

    def record(kind: str, size: int) -> None:
        events.append((kind, size))
        if kind == "wait":
            waiting.set()
        elif kind == "release":
            released.set()

    limiter = RateLimiter(
        1,
        burst=1,
        clock=clock,
        loop=asyncio.get_running_loop(),
        on_event=record,
    )
    await limiter.acquire(1)
    released.clear()

    pending = asyncio.create_task(limiter.acquire(1))
    await waiting.wait()
    assert events == [("release", 1), ("wait", 1)]

    clock.advance(1)
    limiter.notify()
    await released.wait()
    await pending
    assert events == [("release", 1), ("wait", 1), ("release", 1)]


async def test_chunk_larger_than_burst_keeps_its_boundary() -> None:
    clock = ManualClock()
    events: list[tuple[str, int]] = []
    limiter = make_limiter(clock, rate=2, burst=2, events=events)
    stream = make_reader(limiter)

    stream.feed_data(b"ab")
    assert await stream.readany() == b"ab"

    stream.feed_data(b"cde")
    stream.feed_eof()
    pending = asyncio.create_task(stream.readany())
    await asyncio.sleep(0)
    assert events == [("release", 2), ("wait", 3)]

    clock.advance(1.5)
    limiter.notify()
    assert await pending == b"cde"
    assert events == [("release", 2), ("wait", 3), ("release", 3)]


async def test_cancelled_reader_releases_limiter_and_keeps_data() -> None:
    clock = ManualClock()
    events: list[tuple[str, int]] = []
    limiter = make_limiter(clock, rate=1, burst=1, events=events)
    stream = make_reader(limiter)

    # Spend the initial burst, then make a read wait for its one byte.
    await limiter.acquire(1)
    stream.feed_data(b"x")
    stream.feed_eof()
    pending = asyncio.create_task(stream.readany())
    await asyncio.sleep(0)
    assert events == [("release", 1), ("wait", 1)]

    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert events == [("release", 1), ("wait", 1), ("cancel", 1)]
    assert limiter.pending == 0

    clock.advance(1)
    limiter.notify()
    assert await stream.readany() == b"x"
    assert events == [("release", 1), ("wait", 1), ("cancel", 1), ("release", 1)]


async def test_async_read_apis_keep_their_chunking() -> None:
    clock = ManualClock()
    limiter = make_limiter(clock, rate=1000, burst=1000)

    stream = make_reader(limiter)
    stream.feed_data(b"ab")
    stream.feed_eof()
    assert await stream.read(1) == b"a"
    assert await stream.read(1) == b"b"
    assert await stream.read(1) == b""

    stream = make_reader(limiter)
    stream.feed_data(b"one\ntwo\n")
    stream.feed_eof()
    assert await stream.readline() == b"one\n"
    assert await stream.readline() == b"two\n"
    assert await stream.readline() == b""

    stream = make_reader(limiter)
    stream.feed_data(b"a")
    stream.feed_data(b"bc")
    stream.feed_eof()
    assert await stream.readchunk() == (b"a", False)
    assert await stream.readchunk() == (b"bc", False)
    assert await stream.readchunk() == (b"", False)

    stream = make_reader(limiter)
    stream.feed_data(b"abcdef")
    stream.feed_eof()
    assert [chunk async for chunk in stream.iter_chunked(2)] == [b"ab", b"cd", b"ef"]

    stream = make_reader(limiter)
    stream.feed_data(b"abc")
    stream.feed_eof()
    assert [chunk async for chunk in stream.iter_any()] == [b"abc"]

    stream = make_reader(limiter)
    stream.feed_data(b"abc")
    stream.feed_eof()
    assert await stream.readexactly(2) == b"ab"
    assert await stream.readany() == b"c"


async def test_manifest_completes_while_atlas_waits() -> None:
    clock = ManualClock()
    events: list[tuple[str, int]] = []

    manifest_limiter = make_limiter(clock, rate=8, burst=8, events=events)
    atlas_limiter = make_limiter(clock, rate=1, burst=1, events=events)

    manifest = make_reader(manifest_limiter)
    atlas = make_reader(atlas_limiter)
    manifest.feed_data(b"manifest")
    manifest.feed_eof()
    atlas.feed_data(b"atlas")
    atlas.feed_eof()

    assert await manifest.readany() == b"manifest"
    atlas_read = asyncio.create_task(atlas.readany())
    await asyncio.sleep(0)
    assert events == [("release", 8), ("wait", 5)]

    clock.advance(4)
    atlas_limiter.notify()
    assert await atlas_read == b"atlas"
    assert events == [("release", 8), ("wait", 5), ("release", 5)]
    print(events)


async def test_reader_and_writer_have_independent_quotas() -> None:
    clock = ManualClock()
    read_events: list[tuple[str, int]] = []
    write_events: list[tuple[str, int]] = []
    read_limiter = make_limiter(clock, rate=1, burst=1, events=read_events)
    write_limiter = make_limiter(clock, rate=1, burst=1, events=write_events)

    transport = mock.Mock()
    transport.is_closing.return_value = False
    protocol = mock.Mock(transport=transport, _paused=False)
    writer = StreamWriter(
        protocol, asyncio.get_running_loop(), rate_limiter=write_limiter
    )
    await writer.write(b"x", drain=False)

    stream = make_reader(read_limiter)
    stream.feed_data(b"y")
    stream.feed_eof()
    assert await stream.readany() == b"y"

    assert write_events == [("release", 1)]
    assert read_events == [("release", 1)]


async def test_connection_reuses_one_limiter_for_repeated_config() -> None:
    loop = asyncio.get_running_loop()
    handler = ResponseHandler(loop)
    clock = ManualClock()
    limit = RateLimit(10, burst=5, clock=clock)

    handler.set_response_params(read_rate_limit=limit, write_rate_limit=limit)
    read_limiter = handler.read_rate_limiter
    write_limiter = handler.write_rate_limiter
    assert isinstance(read_limiter, RateLimiter)
    assert isinstance(write_limiter, RateLimiter)
    assert read_limiter is not write_limiter

    handler.set_response_params(read_rate_limit=limit, write_rate_limit=limit)
    assert handler.read_rate_limiter is read_limiter
    assert handler.write_rate_limiter is write_limiter

    handler.set_response_params()
    assert handler.read_rate_limiter is None
    assert handler.write_rate_limiter is None


async def test_response_payload_receives_connection_limiter() -> None:
    loop = asyncio.get_running_loop()
    clock = ManualClock()
    limit = RateLimit(10, burst=5, clock=clock)
    handler = ResponseHandler(loop)
    handler.set_response_params(read_rate_limit=limit)

    payload = make_reader()
    message = SimpleNamespace(should_close=False, code=200)

    class Parser:
        def feed_data(
            self, data: bytes
        ) -> tuple[list[tuple[object, StreamReader]], bool, bytes]:
            return [(message, payload)], False, b""

    handler._parser = Parser()  # type: ignore[assignment]
    handler.data_received(b"body")
    received_message, received_payload = await handler.read()

    assert received_message is message
    assert received_payload is payload
    assert payload.rate_limiter is handler.read_rate_limiter


async def test_session_exposes_explicit_limits() -> None:
    clock = ManualClock()
    read_limit = RateLimit(4, burst=2, clock=clock)
    write_limit = RateLimit(2, burst=1, clock=clock)
    async with ClientSession(
        read_rate_limit=read_limit, write_rate_limit=write_limit
    ) as session:
        assert session._read_rate_limit is read_limit
        assert session._write_rate_limit is write_limit
