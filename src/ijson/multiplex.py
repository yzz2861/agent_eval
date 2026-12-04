"""Single-parse, multi-prefix object selection."""

import asyncio
import collections
import io
import threading

from ijson import common
from ijson.adapters import from_iter


class Route:
    """A prefix selection and its local backpressure window."""

    __slots__ = ("prefix", "window", "map_type")

    def __init__(self, prefix, window=1, map_type=None):
        if not isinstance(prefix, str):
            raise TypeError("route prefix must be a string")
        if not isinstance(window, int) or isinstance(window, bool) or window < 1:
            raise ValueError("route window must be a positive integer")
        self.prefix = prefix
        self.window = window
        self.map_type = map_type


class _QueueClosed(Exception):
    pass


class _BoundedQueue:
    def __init__(self, maxsize, condition=None):
        self._items = collections.deque()
        self._condition = condition or threading.Condition()
        self._maxsize = maxsize
        self._closed = False

    def put_nowait(self, item):
        with self._condition:
            if self._closed:
                raise _QueueClosed()
            if len(self._items) >= self._maxsize:
                return False
            self._items.append(item)
            self._condition.notify_all()
            return True

    def get(self):
        with self._condition:
            while not self._items and not self._closed:
                self._condition.wait()
            if not self._items:
                raise StopIteration()
            item = self._items.popleft()
            self._condition.notify_all()
            return item

    def close(self):
        with self._condition:
            self._closed = True
            self._condition.notify_all()

    @property
    def closed(self):
        return self._closed

    def qsize(self):
        return len(self._items)

    def has_space(self):
        return self._closed or len(self._items) < self._maxsize


class _AsyncBoundedQueue:
    def __init__(self, maxsize):
        self._maxsize = maxsize
        self._queue = None
        self._item_available = None
        self._closed = False

    def _ensure_initialized(self):
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=self._maxsize)
            self._item_available = asyncio.Event()

    async def put_nowait(self, item):
        self._ensure_initialized()
        if self._closed:
            raise _QueueClosed()
        if self._queue.qsize() >= self._maxsize:
            return False
        self._queue.put_nowait(item)
        self._item_available.set()
        return True

    async def get(self):
        self._ensure_initialized()
        await asyncio.sleep(0)
        while self._queue.empty() and not self._closed:
            self._item_available.clear()
            await asyncio.sleep(0)
            if self._queue.empty() and not self._closed:
                await self._item_available.wait()
        if not self._queue.empty():
            item = self._queue.get_nowait()
            if not self._queue.empty():
                self._item_available.set()
            return item
        raise _QueueClosed()

    def close(self):
        self._closed = True
        if self._queue is not None:
            self._item_available.set()

    @property
    def closed(self):
        return self._closed

    def qsize(self):
        return self._queue.qsize() if self._queue is not None else 0


class _RouteState:
    def __init__(self, route, queue):
        self.prefix = route.prefix
        self.map_type = route.map_type
        self.queue = queue
        self.depth = 0
        self.builder = None
        self.pending = collections.deque()


class _MultiplexRouter:
    def __init__(self, routes, queues):
        self.states = [
            _RouteState(route, queue)
            for route, queue in zip(routes, queues)
        ]

    def process(self, event):
        prefix, event_type, value = event
        outputs = []
        for state in self.states:
            if state.queue.closed:
                if state.depth == 0:
                    continue
                state.pending.clear()
            if state.depth and not state.queue.closed:
                state.builder.event(event_type, value)
                if event_type in ("end_map", "end_array"):
                    state.depth -= 1
                    if state.depth == 0:
                        outputs.append((state, state.builder.value))
                        state.builder = None
                continue
            if state.depth and state.queue.closed:
                if event_type in ("end_map", "end_array"):
                    state.depth -= 1
                    if state.depth == 0:
                        state.builder = None
                continue
            if event_type in ("start_map", "start_array") and prefix == state.prefix:
                state.builder = common.ObjectBuilder(map_type=state.map_type)
                state.builder.event(event_type, value)
                state.depth = 1
            elif event_type not in ("map_key", "start_map", "start_array",
                                    "end_map", "end_array") and prefix == state.prefix:
                outputs.append((state, value))
        return outputs

    def all_closed(self):
        return all(state.queue.closed for state in self.states)


class MultiplexResult:
    """The independent output streams belonging to a multiplexed parse."""

    def __init__(self, streams):
        self.streams = tuple(streams)
        self._error = None

    def __iter__(self):
        return iter(self.streams)

    def __len__(self):
        return len(self.streams)

    def __getitem__(self, index):
        return self.streams[index]

    def _set_error(self, error):
        if self._error is None:
            self._error = error

    def raise_if_error(self):
        if self._error is not None:
            raise self._error

    def close(self, join_thread=True):
        for stream in self.streams:
            stream._queue.close()
        thread = getattr(self, "_thread", None)
        if join_thread and thread is not None:
            thread.join()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False


class AsyncMultiplexResult:
    """The independent async output streams belonging to a multiplexed parse."""

    def __init__(self, streams):
        self.streams = tuple(streams)
        self._task = None
        self._error = None

    def __iter__(self):
        return iter(self.streams)

    def __len__(self):
        return len(self.streams)

    def __getitem__(self, index):
        return self.streams[index]

    def _set_error(self, error):
        if self._error is None:
            self._error = error

    def raise_if_error(self):
        if self._error is not None:
            raise self._error

    async def aclose(self):
        for stream in self.streams:
            stream._queue.close()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    close = aclose

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_value, traceback):
        await self.aclose()
        return False


class _SyncMultiplexStream:
    def __init__(self, route, queue, result):
        self.route = route
        self._queue = queue
        self._result = result

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return self._queue.get()
        except StopIteration:
            self._result.raise_if_error()
            raise

    def close(self):
        self._queue.close()

    @property
    def window(self):
        return self.route.window

    @property
    def prefix(self):
        return self.route.prefix

    @property
    def closed(self):
        return self._queue.closed


class _AsyncMultiplexStream:
    def __init__(self, route, queue, result):
        self.route = route
        self._queue = queue
        self._result = result

    def __aiter__(self):
        return self

    async def __anext__(self):
        await self._result._ensure_started()
        await asyncio.sleep(0)
        try:
            return await self._queue.get()
        except _QueueClosed:
            self._result.raise_if_error()
            raise StopAsyncIteration()

    async def aclose(self):
        self._queue.close()

    close = aclose

    @property
    def window(self):
        return self.route.window

    @property
    def prefix(self):
        return self.route.prefix

    @property
    def closed(self):
        return self._queue.closed


def _normalize_route(route, default_window, default_map_type):
    if isinstance(route, Route):
        return route
    if isinstance(route, str):
        return Route(route, default_window, default_map_type)
    if isinstance(route, dict):
        return Route(
            route["prefix"],
            route.get("window", default_window),
            route.get("map_type", default_map_type),
        )
    if isinstance(route, (tuple, list)):
        if len(route) == 1:
            prefix = route[0]
            window = default_window
            map_type = default_map_type
        elif len(route) == 2:
            prefix, window = route
            map_type = default_map_type
        elif len(route) == 3:
            prefix, window, map_type = route
        else:
            raise ValueError("route tuples must contain prefix, window and map_type")
        return Route(prefix, window, map_type)
    raise TypeError("routes must be Route, str, dict, tuple, or list")


def _normalize_routes(routes, default_window, default_map_type):
    if not routes:
        raise ValueError("at least one route is required")
    return tuple(
        _normalize_route(route, default_window, default_map_type)
        for route in routes
    )


def _normalize_source(source):
    if isinstance(source, bytes):
        return io.BytesIO(source)
    if isinstance(source, str):
        return io.StringIO(source)
    if hasattr(source, "read"):
        return source
    if hasattr(source, "__aiter__") or hasattr(source, "__iter__"):
        return from_iter(source)
    raise ValueError("Unknown source type: %r" % type(source))


def _get_backend(backend):
    if backend is not None:
        if isinstance(backend, str):
            import ijson
            return ijson.get_backend(backend)
        return backend
    import ijson
    return ijson.get_backend(ijson.backend_name)


def _run_sync(result, source, routes, queues, backend, buf_size, config):
    condition = queues[0]._condition
    router = _MultiplexRouter(routes, queues)
    parser = None
    try:
        parser = backend.parse(source, buf_size=buf_size, **config)
        def deliver_pending():
            for state in router.states:
                while state.pending:
                    value = state.pending[0]
                    if state.queue.closed:
                        state.pending.clear()
                        continue
                    try:
                        if state.queue.put_nowait(value):
                            state.pending.popleft()
                            continue
                    except _QueueClosed:
                        state.pending.clear()
                    break

        def has_pending():
            return any(state.pending for state in router.states)

        def deliver(outputs):
            for state, value in outputs:
                state.pending.append(value)
            deliver_pending()
            while has_pending():
                if router.all_closed():
                    return False
                made_progress = False
                for state in router.states:
                    if not state.pending:
                        continue
                    value = state.pending[0]
                    if state.queue.closed:
                        state.pending.clear()
                        made_progress = True
                        continue
                    try:
                        if state.queue.put_nowait(value):
                            state.pending.popleft()
                            made_progress = True
                    except _QueueClosed:
                        state.pending.clear()
                        made_progress = True
                if not made_progress:
                    def space_available():
                        return any(
                            state.queue.has_space()
                            for state in router.states
                            if state.pending
                        )
                    with condition:
                        condition.wait_for(space_available)
                    for state in router.states:
                        if state.queue.closed:
                            state.pending.clear()
            return True
        for event in parser:
            if router.all_closed():
                break
            if not deliver(router.process(event)):
                break
            if router.all_closed():
                break
    except BaseException as error:
        result._set_error(error)
    finally:
        if parser is not None and hasattr(parser, "close"):
            parser.close()
        for queue in queues:
            queue.close()


async def _run_async(result, source, routes, queues, backend, buf_size, config):
    for queue in queues:
        queue._ensure_initialized()
    router = _MultiplexRouter(routes, queues)
    parser = None
    try:
        parser = backend.parse_async(source, buf_size=buf_size, **config)
        async def deliver(outputs):
            for state, value in outputs:
                state.pending.append(value)
            while any(state.pending for state in router.states):
                made_progress = False
                for state in router.states:
                    if not state.pending:
                        continue
                    value = state.pending[0]
                    if state.queue.closed:
                        state.pending.clear()
                        made_progress = True
                        continue
                    try:
                        if await state.queue.put_nowait(value):
                            state.pending.popleft()
                            made_progress = True
                    except _QueueClosed:
                        state.pending.clear()
                        made_progress = True
                if not made_progress:
                    await asyncio.sleep(0)
        async for event in parser:
            if router.all_closed():
                break
            await deliver(router.process(event))
            if router.all_closed():
                break
    except asyncio.CancelledError:
        pass
    except BaseException as error:
        result._set_error(error)
    finally:
        if parser is not None and hasattr(parser, "aclose"):
            await parser.aclose()
        for queue in queues:
            queue.close()


def multiplex(source, *routes, default_window=1, map_type=None,
              buf_size=64 * 1024, backend=None, **config):
    """Parse ``source`` once and deliver objects from several prefixes."""
    source = _normalize_source(source)
    routes = _normalize_routes(routes, default_window, map_type)
    selected_backend = _get_backend(backend)
    if common.is_async_file(source):
        return _start_async(source, routes, selected_backend, buf_size, config)

    queue_condition = threading.Condition()
    queues = tuple(
        _BoundedQueue(route.window, queue_condition) for route in routes
    )
    result = MultiplexResult(tuple(
        _SyncMultiplexStream(route, queue, None)
        for route, queue in zip(routes, queues)
    ))
    for stream in result.streams:
        stream._result = result
    thread = threading.Thread(
        target=_run_sync,
        args=(result, source, routes, queues, selected_backend, buf_size, config),
        daemon=True,
    )
    thread.start()
    result._thread = thread
    return result


def _start_async(source, routes, backend, buf_size, config):
    queues = tuple(_AsyncBoundedQueue(route.window) for route in routes)
    result = AsyncMultiplexResult(tuple(
        _AsyncMultiplexStream(route, queue, None)
        for route, queue in zip(routes, queues)
    ))
    for stream in result.streams:
        stream._result = result

    async def ensure_started():
        if result._task is None:
            result._task = asyncio.ensure_future(
                _run_async(result, source, routes, queues, backend, buf_size, config)
            )

    result._ensure_started = ensure_started
    return result


def multiplex_async(source, *routes, default_window=1, map_type=None,
                    buf_size=64 * 1024, backend=None, **config):
    """Asynchronous version of :func:`multiplex`."""
    source = _normalize_source(source)
    if not common.is_async_file(source):
        raise ValueError("multiplex_async expects an asynchronous file-like source")
    routes = _normalize_routes(routes, default_window, map_type)
    return _start_async(source, routes, _get_backend(backend), buf_size, config)


def multi_items(source, routes, **kwargs):
    """Compatibility-friendly alias returning multiplexed output streams."""
    return multiplex(source, *routes, **kwargs)
