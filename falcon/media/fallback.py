from __future__ import annotations

from collections.abc import AsyncIterator
from collections.abc import Iterator
from collections.abc import Sequence
from typing import Any

from falcon import errors
from falcon.media.base import BaseHandler
from falcon.typing import AsyncReadableIO
from falcon.typing import ReadableIO

DEFAULT_MAX_PRE_READ = 8 * 1024
"""Default number of bytes that may be buffered for a fallback attempt."""

_EXHAUST_CHUNK_SIZE = 64 * 1024


def _stream_position(stream: Any) -> int | None:
    """Return the current position if the stream can be rewound."""
    try:
        if not stream.seekable():
            return None

        return int(stream.tell())
    except (AttributeError, OSError, TypeError, ValueError):
        return None


class _ReplayableStream:
    """Buffer sync stream reads so that they can be replayed to a handler."""

    __slots__ = ('_buffer', '_closed', '_max_pre_read', '_position', '_stream')

    def __init__(self, stream: ReadableIO, max_pre_read: int) -> None:
        self._stream = stream
        self._max_pre_read = max_pre_read
        self._buffer = b''
        self._position = 0
        self._closed = False

    @property
    def consumed(self) -> int:
        return self._position

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def eof(self) -> bool:
        if self._position < len(self._buffer):
            return False

        return bool(getattr(self._stream, 'eof', False))

    def _record(self, data: bytes) -> None:
        if len(self._buffer) < self._max_pre_read:
            remaining = self._max_pre_read - len(self._buffer)
            self._buffer += data[:remaining]

    def rewind(self) -> None:
        self._position = 0

    def fileno(self) -> Any:
        raise OSError('This IO object does not use a file descriptor')

    def isatty(self) -> bool:
        return False

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def writable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._position

    def read(self, size: int | None = None) -> bytes:
        if self._closed:
            raise ValueError('I/O operation on closed file.')

        if size is not None and size < 0:
            size = None

        if size is None:
            prefix = b''
            if self._position < len(self._buffer):
                prefix = self._buffer[self._position :]
                self._position = len(self._buffer)

            remainder = self._stream.read()
            if remainder:
                self._record(remainder)
                self._position += len(remainder)

            return prefix + remainder

        if size == 0:
            return b''

        prefix = b''
        if self._position < len(self._buffer):
            end = min(len(self._buffer), self._position + size)
            prefix = self._buffer[self._position : end]
            self._position = end
            size -= len(prefix)
            if size == 0:
                return prefix

        remainder = self._stream.read(size)
        if remainder:
            self._record(remainder)
            self._position += len(remainder)

        return prefix + remainder

    def readline(self, limit: int | None = None) -> bytes:
        max_size = None if limit is None or limit < 0 else limit
        chunks: list[bytes] = []
        total = 0

        while max_size is None or total < max_size:
            chunk = self.read(1)
            if not chunk:
                break

            chunks.append(chunk)
            total += 1
            if chunk == b'\n':
                break

        return b''.join(chunks)

    def readlines(self, hint: int | None = None) -> list[bytes]:
        max_size = None if hint is None or hint < 0 else hint
        lines: list[bytes] = []
        total = 0

        while max_size is None or total < max_size:
            line = self.readline()
            if not line:
                break

            lines.append(line)
            total += len(line)

        return lines

    def exhaust(self) -> None:
        while self.read(_EXHAUST_CHUNK_SIZE):
            pass

    def close(self) -> None:
        if self._closed:
            return

        self._closed = True
        close = getattr(self._stream, 'close', None)
        if close is not None:
            close()

    def __iter__(self) -> Iterator[bytes]:
        return self

    def __next__(self) -> bytes:
        line = self.readline()
        if line:
            return line

        raise StopIteration


class _AsyncReplayableStream:
    """Buffer async stream reads so that they can be replayed to a handler."""

    __slots__ = ('_buffer', '_closed', '_max_pre_read', '_position', '_stream')

    def __init__(self, stream: AsyncReadableIO, max_pre_read: int) -> None:
        self._stream = stream
        self._max_pre_read = max_pre_read
        self._buffer = b''
        self._position = 0
        self._closed = False

    @property
    def consumed(self) -> int:
        return self._position

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def eof(self) -> bool:
        if self._position < len(self._buffer):
            return False

        return bool(getattr(self._stream, 'eof', False))

    def _record(self, data: bytes) -> None:
        if len(self._buffer) < self._max_pre_read:
            remaining = self._max_pre_read - len(self._buffer)
            self._buffer += data[:remaining]

    def rewind(self) -> None:
        self._position = 0

    def fileno(self) -> Any:
        raise OSError('This IO object does not use a file descriptor')

    def isatty(self) -> bool:
        return False

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def writable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._position

    async def read(self, size: int | None = None) -> bytes:
        if self._closed:
            raise ValueError('I/O operation on closed file.')

        if size is not None and size < 0:
            size = None

        if size is None:
            prefix = b''
            if self._position < len(self._buffer):
                prefix = self._buffer[self._position :]
                self._position = len(self._buffer)

            remainder = await self._stream.read()
            if remainder:
                self._record(remainder)
                self._position += len(remainder)

            return prefix + remainder

        if size == 0:
            return b''

        prefix = b''
        if self._position < len(self._buffer):
            end = min(len(self._buffer), self._position + size)
            prefix = self._buffer[self._position : end]
            self._position = end
            size -= len(prefix)
            if size == 0:
                return prefix

        remainder = await self._stream.read(size)
        if remainder:
            self._record(remainder)
            self._position += len(remainder)

        return prefix + remainder

    async def readall(self) -> bytes:
        return await self.read()

    async def exhaust(self) -> None:
        while await self.read(_EXHAUST_CHUNK_SIZE):
            pass

    def close(self) -> None:
        if self._closed:
            return

        self._closed = True
        close = getattr(self._stream, 'close', None)
        if close is not None:
            close()

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self._iterate()

    async def _iterate(self) -> AsyncIterator[bytes]:
        while True:
            chunk = await self.read(_EXHAUST_CHUNK_SIZE)
            if not chunk:
                break

            yield chunk


class FallbackHandler(BaseHandler):
    """Try a sequence of media handlers in order.

    A handler may explicitly decline to handle a request body by raising
    :class:`falcon.MediaHandlerRejected` (or another
    :class:`falcon.HTTPUnsupportedMediaType`). In that case, the next handler
    in the sequence is given the complete request body, starting from its
    first byte.

    For non-seekable request streams, only up to ``max_pre_read`` bytes can be
    buffered for replaying the body to the next handler. If the first handler
    reads beyond this limit before declining, the rejection is propagated and
    no fallback handler is invoked.

    Args:
        primary: The first handler to try, or a sequence of handlers.
        *fallbacks: Additional handlers to try, in order.

    Keyword Args:
        fallback: An additional handler, or a sequence of handlers, to try.
        handlers: A sequence of handlers to try (overrides ``primary``).
        max_pre_read: Maximum number of bytes to buffer for non-seekable input
            (default 8 KiB).
        pre_read_limit: Alias for ``max_pre_read``.
    """

    def __init__(
        self,
        primary: BaseHandler | Sequence[BaseHandler] | None = None,
        *fallbacks: BaseHandler,
        fallback: BaseHandler | Sequence[BaseHandler] | None = None,
        handlers: Sequence[BaseHandler] | None = None,
        max_pre_read: int = DEFAULT_MAX_PRE_READ,
        pre_read_limit: int | None = None,
    ) -> None:
        if pre_read_limit is not None:
            max_pre_read = pre_read_limit

        if max_pre_read < 0:
            raise ValueError('max_pre_read must be a non-negative integer')

        if handlers is not None:
            selected = list(handlers)
        elif primary is None:
            selected = []
        elif isinstance(primary, BaseHandler):
            selected = [primary]
        elif isinstance(primary, Sequence):
            selected = list(primary)
        else:
            raise TypeError('primary must be a media handler or a sequence')

        selected.extend(fallbacks)

        if fallback is not None:
            if isinstance(fallback, BaseHandler):
                selected.append(fallback)
            else:
                selected.extend(fallback)

        if not selected:
            raise ValueError('At least one media handler is required.')

        if not all(isinstance(handler, BaseHandler) for handler in selected):
            raise TypeError('All fallback handlers must be BaseHandler instances.')

        self._handlers = tuple(selected)
        self._max_pre_read = max_pre_read

    @property
    def handlers(self) -> tuple[BaseHandler, ...]:
        """Handlers in the order in which they will be tried."""
        return self._handlers

    def _finish_sync(self, handler: BaseHandler, stream: ReadableIO) -> None:
        if handler.exhaust_stream:
            exhaust = getattr(stream, 'exhaust', None)
            if exhaust is not None:
                exhaust()

    async def _finish_async(self, handler: BaseHandler, stream: Any) -> None:
        if handler.exhaust_stream:
            exhaust = getattr(stream, 'exhaust', None)
            if exhaust is not None:
                await exhaust()

    def deserialize(
        self,
        stream: ReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> object:
        position = _stream_position(stream)
        if position is not None:
            return self._deserialize_seekable(
                stream, content_type, content_length, position
            )

        return self._deserialize_replayable(stream, content_type, content_length)

    def _deserialize_seekable(
        self,
        stream: ReadableIO,
        content_type: str | None,
        content_length: int | None,
        position: int,
    ) -> object:
        handlers = self._handlers

        for handler in handlers[:-1]:
            try:
                result = handler.deserialize(stream, content_type, content_length)
            except errors.HTTPUnsupportedMediaType:
                stream.seek(position)  # type: ignore[attr-defined]
            except Exception:
                raise
            else:
                self._finish_sync(handler, stream)
                return result

        result = handlers[-1].deserialize(stream, content_type, content_length)
        self._finish_sync(handlers[-1], stream)
        return result

    def _deserialize_replayable(
        self,
        stream: ReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> object:
        replay_stream = _ReplayableStream(stream, self._max_pre_read)
        last_rejection: errors.HTTPUnsupportedMediaType | None = None

        for handler in self._handlers:
            replay_stream.rewind()
            try:
                result = handler.deserialize(
                    replay_stream, content_type, content_length
                )
            except errors.HTTPUnsupportedMediaType as ex:
                last_rejection = ex
                if replay_stream.consumed > self._max_pre_read:
                    raise
            except Exception:
                raise
            else:
                self._finish_sync(handler, replay_stream)
                return result

        assert last_rejection is not None
        raise last_rejection

    async def deserialize_async(
        self,
        stream: AsyncReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> object:
        position = _stream_position(stream)
        if position is not None:
            return await self._deserialize_seekable_async(
                stream, content_type, content_length, position
            )

        return await self._deserialize_replayable_async(
            stream, content_type, content_length
        )

    async def _deserialize_seekable_async(
        self,
        stream: AsyncReadableIO,
        content_type: str | None,
        content_length: int | None,
        position: int,
    ) -> object:
        handlers = self._handlers

        for handler in handlers[:-1]:
            try:
                result = await handler.deserialize_async(
                    stream, content_type, content_length
                )
            except errors.HTTPUnsupportedMediaType:
                stream.seek(position)  # type: ignore[attr-defined]
            except Exception:
                raise
            else:
                await self._finish_async(handler, stream)
                return result

        result = await handlers[-1].deserialize_async(
            stream, content_type, content_length
        )
        await self._finish_async(handlers[-1], stream)
        return result

    async def _deserialize_replayable_async(
        self,
        stream: AsyncReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> object:
        replay_stream = _AsyncReplayableStream(stream, self._max_pre_read)
        last_rejection: errors.HTTPUnsupportedMediaType | None = None

        for handler in self._handlers:
            replay_stream.rewind()
            try:
                result = await handler.deserialize_async(
                    replay_stream, content_type, content_length
                )
            except errors.HTTPUnsupportedMediaType as ex:
                last_rejection = ex
                if replay_stream.consumed > self._max_pre_read:
                    raise
            except Exception:
                raise
            else:
                await self._finish_async(handler, replay_stream)
                return result

        assert last_rejection is not None
        raise last_rejection

    def serialize(self, media: object, content_type: str) -> bytes:
        return self._handlers[0].serialize(media, content_type)

    async def serialize_async(self, media: object, content_type: str) -> bytes:
        return await self._handlers[0].serialize_async(media, content_type)
