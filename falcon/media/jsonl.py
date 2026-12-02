from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
import json
from typing import Any, Callable, cast, Generic, Protocol, TypeVar

from falcon.media.base import BaseHandler

MediaItemT = TypeVar('MediaItemT')


class PositionableReadableIO(Protocol):
    """Synchronous readable stream that can report its current position."""

    def readline(self, size: int | None = ..., /) -> bytes: ...

    def tell(self) -> int: ...


class PositionableAsyncReadableIO(Protocol):
    """Asynchronous readable stream that can report its current position."""

    def __aiter__(self) -> AsyncIterator[bytes]: ...

    async def read(self, size: int | None = ..., /) -> bytes: ...

    def tell(self) -> int: ...


@dataclass
class MediaParseResult(Generic[MediaItemT]):
    """Result of incrementally parsing a sequence of media items.

    Attributes:
        items: Items that were parsed successfully before parsing stopped.
        error: Parsing error for the first invalid item, or ``None`` when
            the complete body was valid.
        line_number: One-based number of the line containing the first
            invalid item, or ``None`` when the complete body was valid.
        offset: Zero-based byte offset at which the first invalid line
            starts, or ``None`` when that position is not available or the
            complete body was valid.
    """

    items: list[MediaItemT]
    error: ValueError | None = None
    line_number: int | None = None
    offset: int | None = None

    @property
    def complete(self) -> bool:
        """Return ``True`` when the complete body was parsed successfully."""

        return self.error is None


class JSONLinesHandler(BaseHandler):
    """Media handler for line-delimited JSON values.

    Each non-empty line is parsed independently. When an invalid line is
    encountered, parsing stops and a :class:`MediaParseResult` is returned
    containing the values parsed so far, together with the position and
    underlying JSON parsing error for the first invalid line.

    Keyword Arguments:
        loads: Function to use when deserializing each JSON line. Defaults to
            the standard library's :func:`json.loads`.
    """

    exhaust_stream = True

    def __init__(self, loads: Callable[[str], MediaItemT] | None = None) -> None:
        self._loads = loads or json.loads

    def _parse_line(
        self, line: bytes, line_number: int, offset: int | None
    ) -> tuple[MediaItemT | None, MediaParseResult[MediaItemT] | None]:
        try:
            return self._loads(line.decode()), None
        except ValueError as ex:
            return None, MediaParseResult[Any](
                [], error=ex, line_number=line_number, offset=offset
            )

    def _deserialize(
        self, stream: PositionableReadableIO
    ) -> MediaParseResult[MediaItemT]:
        items: list[MediaItemT] = []
        line_number = 0

        while True:
            offset = stream.tell()
            line = stream.readline()
            if not line:
                return MediaParseResult(items)

            line_number += 1
            line = line.rstrip(b'\r\n')
            if not line:
                continue

            item, error_result = self._parse_line(line, line_number, offset)
            if error_result is not None:
                error_result.items = items
                return error_result

            items.append(cast(MediaItemT, item))

    async def _deserialize_async(
        self, stream: PositionableAsyncReadableIO
    ) -> MediaParseResult[MediaItemT]:
        items: list[MediaItemT] = []
        line_number = 0
        buffer = b''

        while True:
            chunk = await stream.read(1)
            if not chunk:
                if buffer:
                    line_number += 1
                    item, error_result = self._parse_line(
                        buffer, line_number, stream.tell() - len(buffer)
                    )
                    if error_result is not None:
                        error_result.items = items
                        return error_result
                    items.append(cast(MediaItemT, item))

                return MediaParseResult(items)

            buffer += chunk
            while b'\n' in buffer:
                raw_line, buffer = buffer.split(b'\n', 1)
                line_number += 1
                if not raw_line:
                    continue

                line = raw_line.rstrip(b'\r')
                offset = stream.tell() - len(buffer) - len(raw_line) - 1
                item, error_result = self._parse_line(line, line_number, offset)
                if error_result is not None:
                    error_result.items = items
                    return error_result
                items.append(cast(MediaItemT, item))

    def deserialize(
        self,
        stream: PositionableReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> MediaParseResult[MediaItemT]:
        """Deserialize a JSON Lines request body incrementally."""

        return self._deserialize(stream)

    async def deserialize_async(
        self,
        stream: PositionableAsyncReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> MediaParseResult[MediaItemT]:
        """Asynchronously deserialize a JSON Lines request body incrementally."""

        return await self._deserialize_async(stream)
