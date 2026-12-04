from __future__ import annotations

from collections.abc import Iterable
from collections.abc import Iterator
from functools import partial
import json
from typing import Any, Callable

from falcon import errors
from falcon.media.base import BaseHandler
from falcon.typing import AsyncReadableIO
from falcon.typing import ReadableIO


class NDJSONLineError:
    """A single NDJSON input line that could not be accepted.

    Only the line number and a short reason are recorded; the offending
    content itself is not retained.

    Attributes:
        index (int): 0-based number of the offending line in the payload.
        reason (str): Machine-friendly reason, one of
            :attr:`~NDJSONLineError.MALFORMED` or
            :attr:`~NDJSONLineError.TOO_LONG`.
    """

    MALFORMED = 'malformed'
    """Reason used when a line is not a valid JSON document."""

    TOO_LONG = 'too_long'
    """Reason used when a line exceeds the configured maximum length."""

    __slots__ = ('index', 'reason')

    def __init__(self, index: int, reason: str) -> None:
        self.index = index
        self.reason = reason

    def __repr__(self) -> str:
        return 'NDJSONLineError(index={0!r}, reason={1!r})'.format(
            self.index, self.reason
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, NDJSONLineError):
            return NotImplemented
        return self.index == other.index and self.reason == other.reason


class NDJSONMedia:
    """Receipt produced by parsing an NDJSON payload line by line.

    Valid items are kept in input order alongside their original line
    numbers, so that they can be cross-referenced against the source
    payload. Rejected lines are reported separately via
    :attr:`~NDJSONMedia.errors`.

    Attributes:
        items (list): Deserialized values from all valid lines, in input
            order.
        indices (list[int]): 0-based line number in the original payload
            for each entry in :attr:`~NDJSONMedia.items`.
        errors (list[NDJSONLineError]): Rejected lines, in input order.
        truncated (bool): Terminal state of the parse. ``True`` when
            parsing stopped before the end of the payload because the
            configured maximum number of lines was reached.
    """

    __slots__ = ('errors', 'indices', 'items', 'truncated')

    def __init__(self) -> None:
        self.items: list[Any] = []
        self.indices: list[int] = []
        self.errors: list[NDJSONLineError] = []
        self.truncated: bool = False

    @property
    def ok(self) -> bool:
        """Whether the payload was fully parsed without any line errors."""
        return not self.truncated and not self.errors

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self) -> Iterator[Any]:
        return iter(self.items)


class NDJSONHandler(BaseHandler):
    """NDJSON (newline-delimited JSON) media handler.

    This handler parses a payload of newline-delimited JSON documents
    line by line, and it is not enabled by default. Opt in explicitly by
    registering it for the :data:`falcon.MEDIA_NDJSON` media type::

        import falcon
        from falcon import media

        ndjson_handler = media.NDJSONHandler()
        extra_handlers = {
            falcon.MEDIA_NDJSON: ndjson_handler,
        }

        app = falcon.App()
        app.req_options.media_handlers.update(extra_handlers)
        app.resp_options.media_handlers.update(extra_handlers)

    Deserialization yields an :class:`NDJSONMedia` receipt rather than
    raising on the first bad line. A line that is not valid JSON, or that
    exceeds ``max_line_length``, is recorded in
    :attr:`NDJSONMedia.errors` (by line number only) and parsing
    continues with the next line, so trailing valid items still show up
    in the receipt. Blank lines are skipped.

    Two conditions are not continuable and abort deserialization instead:
    an empty body raises :class:`falcon.MediaNotFoundError`, and a body
    larger than ``max_body_size`` raises
    :class:`falcon.HTTPContentTooLarge`. When the payload contains more
    lines than ``max_lines``, parsing stops early and the receipt is
    marked as truncated via :attr:`NDJSONMedia.truncated`.

    Responders and other business logic can reuse the same line-by-line
    semantics outside of the media handling flow by calling
    :meth:`~NDJSONHandler.parse_lines` directly.

    Serialization expects an iterable of JSON-serializable items and
    renders one JSON document per line.

    Keyword Arguments:
        dumps (func): Function to use when serializing JSON lines.
        loads (func): Function to use when deserializing JSON lines.
        max_line_length (int): Maximum accepted length of a single line
            in bytes (default ``64 * 1024``). Longer lines are recorded
            as :attr:`NDJSONLineError.TOO_LONG` errors and skipped.
        max_lines (int): Maximum number of lines to parse (default
            ``None``, meaning no limit). Additional lines are not parsed,
            and the receipt is marked as truncated.
        max_body_size (int): Maximum accepted request body size in bytes
            (default ``None``, meaning no limit). A larger body aborts
            deserialization with :class:`falcon.HTTPContentTooLarge`.
    """

    def __init__(
        self,
        dumps: Callable[[Any], str | bytes] | None = None,
        loads: Callable[[str], Any] | None = None,
        max_line_length: int = 64 * 1024,
        max_lines: int | None = None,
        max_body_size: int | None = None,
    ) -> None:
        self._dumps = dumps or partial(json.dumps, ensure_ascii=False)
        self._loads = loads or json.loads
        self._deserialization_errors: tuple[type[Exception], ...] = (ValueError,)

        self._max_line_length = max_line_length
        self._max_lines = max_lines
        self._max_body_size = max_body_size

        # PERF: Test dumps once up front so we can set the proper
        #     line-encoding implementation.
        result = self._dumps({'message': 'Hello World'})
        self._encode_line: Callable[[Any], bytes]
        if isinstance(result, str):
            self._encode_line = self._encode_line_s
        else:
            self._encode_line = self._encode_line_b

        # PERF: Try to detect nonstandard deserialization exception
        #   classes (that do not subclass ValueError) up front, and add
        #   them to the tuple of known deserialization errors.
        try:
            self._loads('frozenset({1})')
        except Exception as ex:
            error_cls = type(ex)
            if not issubclass(error_cls, ValueError):
                self._deserialization_errors += (error_cls,)

    def parse_lines(self, lines: Iterable[bytes]) -> NDJSONMedia:
        """Parse NDJSON lines into a receipt, collecting per-line errors.

        This method implements the line-by-line semantics documented on
        :class:`NDJSONHandler`, and is used by both the synchronous and
        the asynchronous deserialization entry points. Business logic
        may call it directly to reuse the same semantics.

        Args:
            lines (Iterable[bytes]): Lines of an NDJSON payload, with or
                without trailing newline characters.

        Returns:
            NDJSONMedia: A receipt with the parsed items, their original
            line numbers, and any per-line errors.
        """
        receipt = NDJSONMedia()

        for index, raw_line in enumerate(lines):
            if self._max_lines is not None and index >= self._max_lines:
                receipt.truncated = True
                break

            line = raw_line.strip()
            if not line:
                continue

            if len(line) > self._max_line_length:
                receipt.errors.append(NDJSONLineError(index, NDJSONLineError.TOO_LONG))
                continue

            try:
                value = self._loads(line.decode('utf-8'))
            except self._deserialization_errors:
                receipt.errors.append(NDJSONLineError(index, NDJSONLineError.MALFORMED))
                continue

            receipt.items.append(value)
            receipt.indices.append(index)

        return receipt

    def deserialize(
        self,
        stream: ReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> NDJSONMedia:
        data = self._read_body(stream, content_length)
        if not data:
            raise errors.MediaNotFoundError('NDJSON')

        return self.parse_lines(data.splitlines())

    async def deserialize_async(
        self,
        stream: AsyncReadableIO,
        content_type: str | None,
        content_length: int | None,
    ) -> NDJSONMedia:
        data = await self._read_body_async(stream, content_length)
        if not data:
            raise errors.MediaNotFoundError('NDJSON')

        return self.parse_lines(data.splitlines())

    def serialize(self, media: Any, content_type: str | None) -> bytes:
        return b''.join(self._encode_line(item) + b'\n' for item in media)

    def _read_body(self, stream: ReadableIO, content_length: int | None) -> bytes:
        max_body_size = self._max_body_size
        if max_body_size is None:
            return stream.read()

        if content_length is not None and content_length > max_body_size:
            raise self._body_too_large(max_body_size)

        data = stream.read(max_body_size + 1)
        if len(data) > max_body_size:
            raise self._body_too_large(max_body_size)

        return data

    async def _read_body_async(
        self, stream: AsyncReadableIO, content_length: int | None
    ) -> bytes:
        max_body_size = self._max_body_size
        if max_body_size is None:
            return await stream.read()

        if content_length is not None and content_length > max_body_size:
            raise self._body_too_large(max_body_size)

        data = await stream.read(max_body_size + 1)
        if len(data) > max_body_size:
            raise self._body_too_large(max_body_size)

        return data

    @staticmethod
    def _body_too_large(max_body_size: int) -> errors.HTTPContentTooLarge:
        return errors.HTTPContentTooLarge(
            description=(
                'The NDJSON body exceeds the maximum accepted size of '
                '{0} bytes.'.format(max_body_size)
            )
        )

    def _encode_line_s(self, item: Any) -> bytes:
        return self._dumps(item).encode()  # type: ignore[union-attr]

    def _encode_line_b(self, item: Any) -> bytes:
        return self._dumps(item)  # type: ignore[return-value]
