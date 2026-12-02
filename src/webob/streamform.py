"""
Streaming, order-preserving reception of HTML form submissions.

The legacy plant-sample devices submit
``application/x-www-form-urlencoded`` bodies while the new devices submit
``multipart/form-data``.  Both encodings may repeat a field name (for example
the sample number), and the relative order of those repeated values has to be
preserved while the body is consumed incrementally.

This module provides :class:`StreamFormReader`, a pull-based form receiver
that reads a binary stream in small chunks and yields one :class:`FormItem`
at a time.  The request body is never buffered as a whole: after a single
item completes the caller can keep its payload by calling
:meth:`FormItem.spool` (persisted to a temporary file) or release it with
:meth:`FormItem.discard`.  Closing the reader -- explicitly, through a
context manager, or by closing the underlying iterator early -- closes the
stream that was borrowed for the reception.

The parsing semantics mirror the ones WebOb already relies on from
:mod:`cgi` (notably the line-ending handling of multipart parts), so the
yielded values are compatible with :attr:`webob.request.Request.POST`.
"""

from __future__ import annotations

import email.parser
import tempfile
from urllib.parse import unquote_to_bytes

__all__ = [
    "FormItem",
    "FormField",
    "FormPart",
    "StreamFormItem",
    "StreamFormReader",
    "FormParser",
    "FormReceiver",
    "iter_form",
    "stream_form",
    "receive_form",
    "parse_form",
]

#: Default chunk size used when pulling bytes from the borrowed stream.
DEFAULT_CHUNK_SIZE = 8192

#: Payloads smaller than this stay in memory; larger ones roll over to disk.
DEFAULT_SPOOL_MAX_SIZE = 1024 * 1024

_FORM_URLENCODED = "application/x-www-form-urlencoded"
_FORM_MULTIPART = "multipart/form-data"


def _parse_content_type(header):
    """Split a Content-Type header into ``(media_type, parameters)``."""
    if not header:
        return "", {}
    media_type, _, param_text = header.partition(";")
    parameters = {}
    for piece in param_text.split(";"):
        if not piece.strip() or "=" not in piece:
            continue
        key, _, value = piece.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        parameters[key] = value
    return media_type.strip().lower(), parameters


def _decode_token(raw, charset, errors="strict"):
    """Percent-decode a urlencoded token (``+`` means space) and decode text."""
    decoded = unquote_to_bytes(raw.replace(b"+", b" "))
    return decoded.decode(charset or "utf-8", errors)


class _ChunkedSource:
    """A small buffered binary reader over an arbitrary ``read(n)`` stream.

    Every pull records how many bytes were taken from the underlying stream,
    which makes the read position observable while an item is being received.
    """

    def __init__(self, stream, chunk_size=DEFAULT_CHUNK_SIZE):
        if not hasattr(stream, "read"):
            raise TypeError(
                "form stream must be a binary file-like object with a read() method,"
                " got %r" % type(stream)
            )
        chunk_size = int(chunk_size)
        if chunk_size < 1:
            raise ValueError("chunk_size must be a positive integer")
        self.stream = stream
        self.chunk_size = chunk_size
        self._buffer = bytearray()
        #: Bytes pulled from the underlying stream (its read position).
        self.bytes_pulled = 0
        #: Bytes consumed out of the internal buffer by the parser.
        self.bytes_consumed = 0
        self.closed = False

    def pull(self):
        """Pull one chunk from the underlying stream into the buffer."""
        chunk = self.stream.read(self.chunk_size)
        if chunk is None:
            chunk = b""
        if isinstance(chunk, str):
            chunk = chunk.encode("latin-1")
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError(
                "form stream read() must return bytes, got %r" % type(chunk)
            )
        chunk = bytes(chunk)
        self.bytes_pulled += len(chunk)
        self._buffer.extend(chunk)
        return chunk

    def readline(self, limit=None):
        """Read one line including its trailing ``\n`` (file-like semantics)."""
        if limit is not None and limit <= 0:
            return b""
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                end = newline + 1
                if limit is not None and end > limit:
                    end = limit
                line = bytes(self._buffer[:end])
                del self._buffer[:end]
                self.bytes_consumed += len(line)
                return line
            if limit is not None and len(self._buffer) >= limit:
                line = bytes(self._buffer[:limit])
                del self._buffer[:limit]
                self.bytes_consumed += len(line)
                return line
            if not self.pull():
                line = bytes(self._buffer)
                self._buffer.clear()
                self.bytes_consumed += len(line)
                return line

    def read_until_separator(self, separators=(b"&", b";")):
        """Read until the earliest of the single-byte ``separators``.

        Returns ``(data_without_separator, separator_byte)``.  At EOF the
        separator is an empty bytes object.
        """
        while True:
            best_index = -1
            best_separator = b""
            for separator in separators:
                index = self._buffer.find(separator)
                if index >= 0 and (best_index < 0 or index < best_index):
                    best_index = index
                    best_separator = separator
            if best_index >= 0:
                data = bytes(self._buffer[:best_index])
                consumed = best_index + len(best_separator)
                del self._buffer[:consumed]
                self.bytes_consumed += consumed
                return data, best_separator
            if not self.pull():
                data = bytes(self._buffer)
                self._buffer.clear()
                self.bytes_consumed += len(data)
                return data, b""

    def tell(self):
        """Return the number of bytes pulled from the borrowed stream."""
        return self.bytes_pulled

    def close(self):
        if self.closed:
            return
        self.closed = True
        self._buffer.clear()
        close = getattr(self.stream, "close", None)
        if callable(close):
            close()


class FormItem:
    """One completed form field or multipart part.

    Payload bytes are written to a :class:`tempfile.SpooledTemporaryFile`
    while the item is received, so small fields stay in memory and large
    uploads automatically roll over to disk.  After the item is yielded the
    caller decides its fate:

    * :meth:`spool` forces the payload onto a temporary file and keeps it;
    * :meth:`discard` releases the payload immediately.
    """

    def __init__(
        self,
        name,
        *,
        filename=None,
        content_type=None,
        headers=None,
        charset="utf-8",
        errors="strict",
        spool_max_size=DEFAULT_SPOOL_MAX_SIZE,
        spool_dir=None,
        spool_prefix="webob-form-",
        spool_suffix=".part",
        start=0,
        end=0,
    ):
        self.name = name
        self.filename = filename
        self.content_type = content_type
        self.headers = headers if headers is not None else email.message.Message()
        self.charset = charset or "utf-8"
        self.errors = errors
        #: Wire offset (parser-consumed bytes) where the item starts.
        self.start = start
        #: Wire offset just after the item's terminating delimiter.
        self.end = end
        self._spool_max_size = spool_max_size
        self._spool_dir = spool_dir
        self._spool_prefix = spool_prefix
        self._spool_suffix = spool_suffix
        self._sink = tempfile.SpooledTemporaryFile(
            max_size=spool_max_size,
            mode="w+b",
            dir=spool_dir,
            prefix=spool_prefix,
            suffix=spool_suffix,
        )
        self._size = 0
        #: True once :meth:`discard`/:meth:`close` released the payload.
        self.discarded = False
        #: True once :meth:`spool` guaranteed a disk-backed file.
        self.spooled = False

    def _write(self, data):
        if self.discarded:
            raise RuntimeError("cannot write to a discarded FormItem")
        self._sink.write(data)
        self._size += len(data)

    def _finish(self):
        self._sink.seek(0)

    def _require_live(self):
        if self.discarded or self._sink is None:
            raise ValueError("FormItem %r has been discarded" % self.name)

    @property
    def size(self):
        """Number of payload bytes received for this item."""
        return self._size

    @property
    def file(self):
        """Seekable binary file-like object holding the payload."""
        self._require_live()
        self._sink.seek(0)
        return self._sink

    @property
    def data(self):
        """The complete payload as ``bytes``."""
        self._require_live()
        self._sink.seek(0)
        try:
            return self._sink.read()
        finally:
            self._sink.seek(0)

    @property
    def value(self):
        """Decoded text for ordinary fields; raw bytes for file parts."""
        if self.filename is not None:
            return self.data
        return self.data.decode(self.charset, self.errors)

    @property
    def text(self):
        """The payload decoded as text using the item's charset."""
        return self.data.decode(self.charset, self.errors)

    def read(self, size=-1):
        """Read payload bytes from the current sink position."""
        self._require_live()
        return self._sink.read(size)

    def spool(self, dir=None, prefix=None, suffix=None):
        """Persist this item's payload to a disk-backed temporary file.

        Returns the item so it can be used fluently.  The payload remains
        available through :attr:`file`, :attr:`data` and :attr:`value`.
        """
        self._require_live()
        sink = self._sink
        if isinstance(sink, tempfile.SpooledTemporaryFile):
            if dir is not None or prefix is not None or suffix is not None:
                # Recreate the spool with the requested naming before rollover.
                data = sink.read()
                sink.close()
                sink = tempfile.SpooledTemporaryFile(
                    max_size=0,
                    mode="w+b",
                    dir=dir if dir is not None else self._spool_dir,
                    prefix=prefix if prefix is not None else self._spool_prefix,
                    suffix=suffix if suffix is not None else self._spool_suffix,
                )
                sink.write(data)
                self._sink = sink
            sink.rollover()
        self.spooled = True
        self._sink.seek(0)
        return self

    def save(self, path):
        """Copy the payload to the named ``path`` and return it."""
        self._require_live()
        with open(path, "wb") as output:
            self._sink.seek(0)
            while True:
                chunk = self._sink.read(65536)
                if not chunk:
                    break
                output.write(chunk)
        self._sink.seek(0)
        return path

    def discard(self):
        """Release this item's payload and its temporary file."""
        if self.discarded:
            return self
        self.discarded = True
        sink = self._sink
        self._sink = None
        if sink is not None:
            sink.close()
        return self

    def close(self):
        """Alias for :meth:`discard` (releases the item's storage)."""
        return self.discard()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.discard()
        return False

    def __repr__(self):
        if self.filename is not None:
            return "<FormItem name=%r filename=%r content_type=%r size=%d>" % (
                self.name,
                self.filename,
                self.content_type,
                self._size,
            )
        return "<FormItem name=%r size=%d>" % (self.name, self._size)


class StreamFormReader:
    """Continuously consume a urlencoded or multipart form stream.

    Instances are iterators yielding :class:`FormItem` in wire order.  Use
    :func:`iter_form` as the entry point, or construct this class directly
    with a binary stream and a Content-Type header value.

    The borrowed stream is closed when the reader is closed (including early
    stop via :meth:`close` or the context-manager protocol) when
    ``close_stream`` is true.
    """

    def __init__(
        self,
        stream,
        content_type=None,
        *,
        charset=None,
        errors="strict",
        chunk_size=DEFAULT_CHUNK_SIZE,
        spool_max_size=DEFAULT_SPOOL_MAX_SIZE,
        spool_dir=None,
        close_stream=True,
    ):
        # A WebOb Request (or anything exposing ``environ``) is accepted so
        # the same entry works for request objects and bare chunked streams.
        if hasattr(stream, "environ") and hasattr(stream, "body_file_raw"):
            request = stream
            stream = request.body_file_raw
            if content_type is None:
                content_type = request.environ.get("CONTENT_TYPE", "")
            if charset is None:
                charset = getattr(request, "charset", "utf-8") or "utf-8"
        self._source = _ChunkedSource(stream, chunk_size=chunk_size)
        self.content_type = content_type or ""
        self.charset = charset or "utf-8"
        self.errors = errors
        self.spool_max_size = spool_max_size
        self.spool_dir = spool_dir
        self.close_stream = close_stream
        self.closed = False
        #: All items yielded so far, in reception order.
        self.items = []

        media_type, parameters = _parse_content_type(self.content_type)
        self.media_type = media_type
        boundary = parameters.get("boundary")
        if media_type == _FORM_MULTIPART:
            if not boundary:
                raise ValueError(
                    "multipart/form-data Content-Type requires a boundary parameter"
                )
            self.boundary = boundary.encode("ascii")
            self._mode = "multipart"
        elif media_type in ("", _FORM_URLENCODED):
            self.boundary = None
            self._mode = "urlencoded"
        else:
            raise ValueError(
                "Unsupported form Content-Type for streaming reception: %r"
                % self.content_type
            )
        self._generator = self._consume()

    # -- observation ----------------------------------------------------

    @property
    def bytes_read(self):
        """Bytes pulled from the borrowed stream so far."""
        return self._source.bytes_pulled

    @property
    def position(self):
        """Read position in the borrowed stream (bytes pulled)."""
        return self._source.bytes_pulled

    def tell(self):
        """Return the current read position in the borrowed stream."""
        return self._source.tell()

    # -- iteration / lifecycle -----------------------------------------

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._generator)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def close(self):
        """Stop reception and close the borrowed stream.

        Safe to call repeatedly.  Items already yielded keep their own
        spooled/discard state; only the source stream is released here.
        """
        if self.closed:
            return
        self.closed = True
        generator = self._generator
        if generator is not None:
            generator.close()
        if self.close_stream:
            self._source.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def as_multidict(self):
        """Consume the remaining items and return an order-preserving MultiDict.

        Repeated field names appear as repeated entries in wire order;
        file parts are stored as their :class:`FormItem` (which exposes
        ``name``, ``filename`` and ``file`` like a ``cgi.FieldStorage``).
        """
        from webob.multidict import MultiDict

        result = MultiDict()
        for item in self:
            if item.filename is not None:
                result.add(item.name, item)
            else:
                result.add(item.name, item.value)
        return result

    # -- parsing --------------------------------------------------------

    def _make_item(self, name, **kwargs):
        kwargs.setdefault("charset", self.charset)
        kwargs.setdefault("errors", self.errors)
        kwargs.setdefault("spool_max_size", self.spool_max_size)
        kwargs.setdefault("spool_dir", self.spool_dir)
        return FormItem(name, **kwargs)

    def _consume(self):
        try:
            if self._mode == "urlencoded":
                yield from self._iter_urlencoded()
            else:
                yield from self._iter_multipart()
        finally:
            if self.close_stream and not self._source.closed:
                self._source.close()

    def _iter_urlencoded(self):
        source = self._source
        while True:
            pair, separator = source.read_until_separator()
            if separator == b"":
                if not pair:
                    # Clean EOF (or a trailing separator with nothing after it).
                    break
                # Otherwise this is the final pair without a trailing separator.
            elif not pair:
                # Empty segment (leading/doubled separator); parse_qsl_text
                # drops these as well.
                continue
            name_raw, has_equals, value_raw = pair.partition(b"=")
            if not has_equals:
                value_raw = b""
            name = _decode_token(name_raw, self.charset, self.errors)
            value_bytes = unquote_to_bytes(value_raw.replace(b"+", b" "))
            start = source.bytes_consumed - len(pair) - len(separator)
            item = self._make_item(name, start=start, end=source.bytes_consumed)
            item._write(value_bytes)
            item._finish()
            self.items.append(item)
            yield item

    def _iter_multipart(self):
        source = self._source
        next_marker = b"--" + self.boundary
        last_marker = next_marker + b"--"

        if self._skip_to_first_boundary(next_marker, last_marker):
            # The first boundary line is already the closing marker: empty form.
            return
        while True:
            header_block = b""
            while True:
                line = source.readline()
                if not line:
                    raise ValueError("truncated multipart form: missing part headers")
                header_block += line
                if not line.strip():
                    break

            headers = email.parser.BytesParser().parsebytes(header_block)
            disposition = headers.get("content-disposition") or ""
            name = _disposition_name(headers, disposition)
            filename = headers.get_filename()
            if "content-type" in headers:
                content_type = headers.get_content_type()
                part_charset = (
                    headers.get_param("charset", header="content-type") or self.charset
                )
            else:
                content_type = None
                part_charset = self.charset

            item = self._make_item(
                name,
                filename=filename,
                content_type=content_type,
                headers=headers,
                charset=part_charset,
                start=source.bytes_consumed,
            )
            is_last = self._read_part_content(item, next_marker, last_marker)
            item._finish()
            item.end = source.bytes_consumed
            self.items.append(item)
            yield item

            if is_last:
                return

    def _skip_to_first_boundary(self, next_marker, last_marker):
        source = self._source
        while True:
            line = source.readline()
            if not line:
                raise ValueError("multipart form boundary not found")
            stripped = line.strip()
            if stripped == next_marker:
                return False
            if stripped == last_marker:
                return True

    def _read_part_content(self, item, next_marker, last_marker):
        """Read one part's payload up to its boundary line.

        The line-ending bookkeeping mirrors ``cgi.FieldStorage`` so the
        CRLF/LF immediately preceding the boundary is treated as part of
        the delimiter while all other line breaks are preserved.
        Returns ``True`` for the closing boundary and ``False`` otherwise.
        """
        source = self._source
        pending_ending = b""
        last_line_had_lf = True
        while True:
            line = source.readline(1 << 16)
            if not line:
                raise ValueError("truncated multipart part: boundary not found")
            if pending_ending == b"\r":
                line = pending_ending + line
                pending_ending = b""
            if line.startswith(b"--") and last_line_had_lf:
                stripped = line.rstrip()
                if stripped == next_marker:
                    return False
                if stripped == last_marker:
                    return True
            previous_ending = pending_ending
            if line.endswith(b"\r\n"):
                pending_ending = b"\r\n"
                line = line[:-2]
                last_line_had_lf = True
            elif line.endswith(b"\n"):
                pending_ending = b"\n"
                line = line[:-1]
                last_line_had_lf = True
            elif line.endswith(b"\r"):
                pending_ending = b"\r"
                line = line[:-1]
                last_line_had_lf = False
            else:
                pending_ending = b""
                last_line_had_lf = False
            item._write(previous_ending + line)


def _disposition_name(headers, disposition):
    name = headers.get_param("name", header="content-disposition")
    if name:
        return name
    # Defensive fallback for headers that the email parser did not parametrize.
    for piece in disposition.split(";"):
        piece = piece.strip()
        if piece.lower().startswith("name="):
            value = piece[5:].strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            return value
    return ""


def iter_form(stream, content_type=None, **kwargs):
    """Create a :class:`StreamFormReader` for ``stream`` and ``content_type``.

    ``stream`` may be a binary file-like object (such as a chunked input
    double or ``environ['wsgi.input']``) or a :class:`webob.Request`.
    ``content_type`` is the full Content-Type header value; when a request is
    passed it is taken from the request automatically.

    The returned reader is a one-shot iterator yielding :class:`FormItem`
    instances in wire order.  Use it as a context manager or call
    :meth:`StreamFormReader.close` to stop early and release the borrowed
    stream.
    """
    return StreamFormReader(stream, content_type, **kwargs)


#: Descriptive aliases for callers that prefer the parser/receiver naming.
stream_form = iter_form
receive_form = iter_form
FormParser = StreamFormReader
FormReceiver = StreamFormReader
FormField = FormItem
FormPart = FormItem
StreamFormItem = FormItem


def parse_form(stream, content_type=None, **kwargs):
    """Consume a form stream completely and return an order-preserving MultiDict.

    Repeated field names appear as repeated entries in wire order; file parts
    are stored as their :class:`FormItem`.
    """
    return iter_form(stream, content_type, **kwargs).as_multidict()
