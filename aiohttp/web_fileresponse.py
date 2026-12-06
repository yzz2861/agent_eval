import asyncio
import io
import math
import os
import pathlib
import sys
import threading
from collections.abc import Awaitable, Callable
from contextlib import suppress
from enum import Enum, auto
from mimetypes import MimeTypes
from stat import S_IFREG, S_ISREG
from types import MappingProxyType, SimpleNamespace
from typing import TYPE_CHECKING, BinaryIO, Final, cast
from weakref import finalize

from . import hdrs
from .abc import AbstractStreamWriter
from .helpers import DEFAULT_CHUNK_SIZE, ETAG_ANY, ETag, must_be_empty_body
from .typedefs import LooseHeaders, PathLike
from .web_exceptions import (
    HTTPForbidden,
    HTTPNotFound,
    HTTPNotModified,
    HTTPPartialContent,
    HTTPPreconditionFailed,
    HTTPRequestRangeNotSatisfiable,
)
from .web_response import StreamResponse

__all__ = ("FileResponse", "FileResponseSource", "FileSource")

if TYPE_CHECKING:
    from .web_request import BaseRequest

try:
    import aiofastnet
except ImportError:
    aiofastnet = None  # type: ignore[assignment]


_T_OnChunkSent = Callable[[bytes], Awaitable[None]] | None


NOSENDFILE: Final[bool] = bool(os.environ.get("AIOHTTP_NOSENDFILE"))

CONTENT_TYPES: Final[MimeTypes] = MimeTypes()

# File extension to IANA encodings map that will be checked in the order defined.
ENCODING_EXTENSIONS = MappingProxyType(
    {ext: CONTENT_TYPES.encodings_map[ext] for ext in (".br", ".gz")}
)

FALLBACK_CONTENT_TYPE = "application/octet-stream"

# Provide additional MIME type/extension pairs to be recognized.
# https://en.wikipedia.org/wiki/List_of_archive_formats#Compression_only
ADDITIONAL_CONTENT_TYPES = MappingProxyType(
    {
        "application/gzip": ".gz",
        "application/x-brotli": ".br",
        "application/x-bzip2": ".bz2",
        "application/x-compress": ".Z",
        "application/x-xz": ".xz",
    }
)


class _FileResponseResult(Enum):
    """The result of the file response."""

    SEND_FILE = auto()  # Ie a regular file to send
    NOT_ACCEPTABLE = auto()  # Ie a socket, or non-regular file
    PRE_CONDITION_FAILED = auto()  # Ie If-Match or If-None-Match failed
    NOT_MODIFIED = auto()  # 304 Not Modified


# Add custom pairs and clear the encodings map so guess_type ignores them.
CONTENT_TYPES.encodings_map.clear()
for content_type, extension in ADDITIONAL_CONTENT_TYPES.items():
    CONTENT_TYPES.add_type(content_type, extension)


_CLOSE_FUTURES: set[asyncio.Future[None]] = set()


class _FileSourceClosed(RuntimeError):
    """The source no longer accepts new readers."""


class _SharedReader:
    """A positioned reader for a file object that cannot be duplicated."""

    def __init__(self, fileobj: BinaryIO, lock: threading.RLock, size: int) -> None:
        self._fileobj = fileobj
        self._lock = lock
        self._size = size
        self._position = 0
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def fileno(self) -> int:
        return self._fileobj.fileno()

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            position = offset
        elif whence == os.SEEK_CUR:
            position = self._position + offset
        elif whence == os.SEEK_END:
            position = self._size + offset
        else:
            raise ValueError(f"invalid whence: {whence}")
        if position < 0:
            raise ValueError("negative seek position")
        self._position = position
        return position

    def tell(self) -> int:
        return self._position

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed file")
        with self._lock:
            original_position = self._fileobj.tell()
            try:
                self._fileobj.seek(self._position)
                data = self._fileobj.read(size)
                self._position = self._fileobj.tell()
            finally:
                self._fileobj.seek(original_position)
        return data

    def __getattr__(self, name: str) -> object:
        return getattr(self._fileobj, name)

    def close(self) -> None:
        self._closed = True


class _FdReader:
    """A positioned reader backed by a duplicated file descriptor."""

    def __init__(
        self, fd: int, size: int, lock: threading.RLock, source_fileobj: BinaryIO
    ) -> None:
        self._fd = fd
        self._size = size
        self._lock = lock
        self._source_fileobj = source_fileobj
        self._position = 0
        self._closed = False
        self._pread = getattr(os, "pread", None)
        self._fileobj: BinaryIO | None = None
        if self._pread is None:
            self._fileobj = os.fdopen(fd, "rb", closefd=True)

    @property
    def closed(self) -> bool:
        return self._closed

    def fileno(self) -> int:
        return self._fd

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            position = offset
        elif whence == os.SEEK_CUR:
            position = self._position + offset
        elif whence == os.SEEK_END:
            position = self._size + offset
        else:
            raise ValueError(f"invalid whence: {whence}")
        if position < 0:
            raise ValueError("negative seek position")
        self._position = position
        return position

    def tell(self) -> int:
        return self._position

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed file")
        if size < 0:
            size = max(self._size - self._position, 0)
        if self._pread is not None:
            data = self._pread(self._fd, size, self._position)
        else:
            assert self._fileobj is not None
            with self._lock:
                original_position = self._fileobj.tell()
                try:
                    self._fileobj.seek(self._position)
                    data = self._fileobj.read(size)
                    self._position = self._fileobj.tell()
                finally:
                    self._fileobj.seek(original_position)
                return data
        self._position += len(data)
        return data

    def __getattr__(self, name: str) -> object:
        return getattr(self._source_fileobj, name)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._fileobj is not None:
            self._fileobj.close()
        else:
            os.close(self._fd)


class _FileBorrow:
    """A file-like lease from a :class:`FileSource`."""

    def __init__(self, source: "FileSource", fileobj: BinaryIO) -> None:
        self._source = source
        self._fileobj = fileobj
        self._closed = False
        self._remaining: int | None = None

    @property
    def closed(self) -> bool:
        return self._closed

    def __getattr__(self, name: str) -> object:
        return getattr(self._fileobj, name)

    def fileno(self) -> int:
        return self._fileobj.fileno()

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._fileobj.seek(offset, whence)

    def tell(self) -> int:
        return self._fileobj.tell()

    def read(self, size: int = -1) -> bytes:
        if self._remaining is not None:
            if self._remaining <= 0:
                return b""
            size = self._remaining if size < 0 else min(size, self._remaining)
        data = self._fileobj.read(size)
        if self._remaining is not None:
            self._remaining -= len(data)
        return data

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._fileobj.close()
        finally:
            self._source._release(self)

    release = close

    def __enter__(self) -> "_FileBorrow":
        if self._closed:
            raise ValueError("I/O operation on closed file")
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


_FileReader = BinaryIO | _FileBorrow


class FileSource:
    """An open file that can be lent to multiple response readers.

    Each :meth:`borrow` call gets an independent file descriptor when the
    underlying object supports it, so concurrent ranges do not share a seek
    position.  The source keeps the original object open until the owner and
    every borrowed reader have released it.
    """

    def __init__(
        self,
        fileobj: BinaryIO | None = None,
        *,
        file: BinaryIO | None = None,
        size: int | None = None,
        mtime_ns: int | None = None,
        close: bool = True,
    ) -> None:
        if fileobj is None:
            fileobj = file
        elif file is not None:
            raise TypeError("fileobj and file are mutually exclusive")
        if fileobj is None:
            raise TypeError("fileobj or file is required")
        self._fileobj = fileobj
        self._close_file = close
        self._lock = threading.RLock()
        self._owner_released = False
        self._borrowers = 0
        self._refs = 1
        self._closed = False
        self._close_count = 0

        try:
            fd = fileobj.fileno()
        except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
            fd = None
        else:
            if fd < 0:
                fd = None

        if fd is not None:
            st = os.fstat(fd)
            stat_mtime_ns = st.st_mtime_ns if mtime_ns is None else mtime_ns
            self._stat = SimpleNamespace(
                st_size=st.st_size if size is None else size,
                st_mtime=st.st_mtime if mtime_ns is None else stat_mtime_ns / 1e9,
                st_mtime_ns=stat_mtime_ns,
                st_mode=st.st_mode,
            )
        else:
            if size is None:
                size = self._file_size(fileobj)
            stat_mtime_ns = 0 if mtime_ns is None else mtime_ns
            self._stat = SimpleNamespace(
                st_size=size,
                st_mtime=stat_mtime_ns / 1e9,
                st_mtime_ns=stat_mtime_ns,
                st_mode=S_IFREG,
            )
        self._fd = fd
        self._name = getattr(fileobj, "name", None)
        self._finalizer = finalize(self, self._finalize, fileobj, close)

    @staticmethod
    def _file_size(fileobj: BinaryIO) -> int:
        getbuffer = getattr(fileobj, "getbuffer", None)
        if getbuffer is not None:
            return len(getbuffer())
        original_position = fileobj.tell()
        try:
            fileobj.seek(0, os.SEEK_END)
            return fileobj.tell()
        finally:
            fileobj.seek(original_position)

    @staticmethod
    def _finalize(fileobj: BinaryIO, close: bool) -> None:
        if close:
            with suppress(OSError, ValueError):
                fileobj.close()

    @classmethod
    def open(cls, path: PathLike) -> "FileSource":
        """Open *path* and return a source that owns the descriptor."""
        return cls(pathlib.Path(path).open("rb"))

    @property
    def fileobj(self) -> BinaryIO:
        return self._fileobj

    @property
    def name(self) -> object:
        return self._name

    @property
    def size(self) -> int:
        return cast(int, self._stat.st_size)

    @property
    def stat(self) -> os.stat_result:
        return cast(os.stat_result, self._stat)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def close_count(self) -> int:
        """How many times the underlying object was closed by this source."""
        return self._close_count

    @property
    def reader_count(self) -> int:
        return self._borrowers

    @property
    def borrow_count(self) -> int:
        return self._borrowers

    @property
    def ref_count(self) -> int:
        return self._refs

    def borrow(self, offset: int = 0, count: int | None = None) -> _FileBorrow:
        """Return a context-managed reader with its own file position."""
        if offset < 0:
            raise ValueError("offset must not be negative")
        if count is not None and count < 0:
            raise ValueError("count must not be negative")
        with self._lock:
            if self._closed or self._owner_released:
                raise _FileSourceClosed("FileSource is closed")
            self._borrowers += 1
            self._refs += 1
            try:
                if self._fd is None:
                    fileobj = cast(
                        BinaryIO,
                        _SharedReader(self._fileobj, self._lock, self.size),
                    )
                else:
                    fileobj = cast(
                        BinaryIO,
                        _FdReader(
                            os.dup(self._fd), self.size, self._lock, self._fileobj
                        ),
                    )
            except BaseException:
                self._borrowers -= 1
                self._refs -= 1
                raise
            borrow = _FileBorrow(self, fileobj)
            if offset:
                borrow.seek(offset)
            borrow._remaining = count
            return borrow

    acquire = borrow
    lease = borrow

    def _release(self, borrow: _FileBorrow) -> None:
        with self._lock:
            self._borrowers -= 1
            self._refs -= 1
            self._maybe_close()

    def _maybe_close(self) -> None:
        if self._refs or self._closed:
            return
        self._closed = True
        self._finalizer.detach()
        if self._close_file:
            self._close_count += 1
            with suppress(OSError, ValueError):
                self._fileobj.close()

    def close(self) -> None:
        """Release the owner reference.

        The underlying object is closed after any active readers have also
        released their borrows.
        """
        with self._lock:
            if self._owner_released:
                return
            self._owner_released = True
            self._refs -= 1
            self._maybe_close()

    release = close

    def __enter__(self) -> "FileSource":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


FileResponseSource = FileSource


class FileResponse(StreamResponse):
    """A response object can be used to send files."""

    _preparing = False
    _started = False

    def __init__(
        self,
        path: PathLike | BinaryIO | FileSource | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        status: int = 200,
        reason: str | None = None,
        headers: LooseHeaders | None = None,
        text_charset: str | None = None,
        *,
        source: FileSource | BinaryIO | None = None,
        fileobj: BinaryIO | None = None,
        file: FileSource | BinaryIO | None = None,
    ) -> None:
        super().__init__(status=status, reason=reason, headers=headers)

        provided = [item for item in (source, fileobj, file) if item is not None]
        if len(provided) > 1:
            raise TypeError("source, fileobj and file are mutually exclusive")

        file_source: FileSource | None = None
        owns_source = False
        if isinstance(path, FileSource):
            file_source = path
            path = None
        elif path is not None and self._is_file_object(path):
            file_source = FileSource(cast(BinaryIO, path))
            owns_source = True
            path = None

        if provided:
            candidate = provided[0]
            if isinstance(candidate, FileSource):
                file_source = candidate
                owns_source = False
            else:
                file_source = FileSource(candidate)
                owns_source = True

        if file_source is None and path is None:
            raise TypeError("path or an open file source is required")

        self._file_source = file_source
        self._owns_file_source = owns_source
        if path is not None:
            self._path = pathlib.Path(cast(PathLike, path))
        else:
            assert file_source is not None
            name = file_source.name
            if isinstance(name, (str, bytes, os.PathLike)):
                self._path = pathlib.Path(os.fsdecode(os.fspath(name)))
            else:
                self._path = pathlib.Path("")
        self._chunk_size = chunk_size
        if text_charset == "":
            raise ValueError("text_charset must not be an empty string")
        self._text_charset = text_charset

    @staticmethod
    def _is_file_object(value: object) -> bool:
        return (
            not isinstance(value, (str, bytes, os.PathLike))
            and callable(getattr(value, "read", None))
            and (hasattr(value, "seek") or hasattr(value, "fileno"))
        )

    @classmethod
    def from_file(
        cls,
        fileobj: BinaryIO,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        status: int = 200,
        reason: str | None = None,
        headers: LooseHeaders | None = None,
        text_charset: str | None = None,
    ) -> "FileResponse":
        """Create a response from an already-open file."""
        return cls(
            fileobj=fileobj,
            chunk_size=chunk_size,
            status=status,
            reason=reason,
            headers=headers,
            text_charset=text_charset,
        )

    @classmethod
    def from_source(
        cls,
        source: FileSource,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        status: int = 200,
        reason: str | None = None,
        headers: LooseHeaders | None = None,
        text_charset: str | None = None,
    ) -> "FileResponse":
        """Create a response that borrows from an existing source."""
        return cls(
            source=source,
            chunk_size=chunk_size,
            status=status,
            reason=reason,
            headers=headers,
            text_charset=text_charset,
        )

    def _seek_and_read(self, fobj: _FileReader, offset: int, chunk_size: int) -> bytes:
        fobj.seek(offset)
        return fobj.read(chunk_size)

    async def _sendfile_fallback(
        self, writer: AbstractStreamWriter, fobj: _FileReader, offset: int, count: int
    ) -> AbstractStreamWriter:
        # To keep memory usage low,fobj is transferred in chunks
        # controlled by the constructor's chunk_size argument.

        chunk_size = self._chunk_size
        loop = asyncio.get_running_loop()
        chunk = await loop.run_in_executor(
            None, self._seek_and_read, fobj, offset, min(chunk_size, count)
        )
        while chunk:
            await writer.write(chunk)
            count = count - len(chunk)
            if count <= 0:
                break
            chunk = await loop.run_in_executor(None, fobj.read, min(chunk_size, count))

        await writer.drain()
        return writer

    async def _sendfile(
        self, request: "BaseRequest", fobj: _FileReader, offset: int, count: int
    ) -> AbstractStreamWriter:
        writer = await super().prepare(request)
        assert writer is not None

        if NOSENDFILE or self.compression:
            return await self._sendfile_fallback(writer, fobj, offset, count)

        try:
            fobj.fileno()
        except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
            return await self._sendfile_fallback(writer, fobj, offset, count)

        loop = request._loop
        transport = request.transport
        if transport is None:
            raise ConnectionResetError("Connection lost")

        try:
            if aiofastnet is not None:
                await aiofastnet.sendfile(loop, transport, fobj, offset, count)
            else:
                await loop.sendfile(transport, fobj, offset, count)  # type: ignore[unreachable]
        except NotImplementedError:
            return await self._sendfile_fallback(writer, fobj, offset, count)
        except BaseException:
            # An aiofastnet transport keeps sending from fobj after a cancellation.
            transport.abort()
            raise

        await super().write_eof()
        return writer

    @staticmethod
    def _etag_match(etag_value: str, etags: tuple[ETag, ...], *, weak: bool) -> bool:
        if len(etags) == 1 and etags[0].value == ETAG_ANY:
            return True
        return any(
            etag.value == etag_value for etag in etags if weak or not etag.is_weak
        )

    async def _not_modified(
        self, request: "BaseRequest", etag_value: str, last_modified: float
    ) -> AbstractStreamWriter | None:
        self.set_status(HTTPNotModified.status_code)
        self._length_check = False
        self.etag = etag_value
        self.last_modified = last_modified
        # Delete any Content-Length headers provided by user. HTTP 304
        # should always have empty response body
        return await super().prepare(request)

    async def _precondition_failed(
        self, request: "BaseRequest"
    ) -> AbstractStreamWriter | None:
        self.set_status(HTTPPreconditionFailed.status_code)
        self.content_length = 0
        return await super().prepare(request)

    def _check_preconditions(
        self, request: "BaseRequest", st: os.stat_result
    ) -> _FileResponseResult:
        etag_value = f"{st.st_mtime_ns:x}-{st.st_size:x}"

        # https://www.rfc-editor.org/rfc/rfc9110#section-13.1.1-2
        if (ifmatch := request.if_match) is not None and not self._etag_match(
            etag_value, ifmatch, weak=False
        ):
            return _FileResponseResult.PRE_CONDITION_FAILED

        if (
            (unmodsince := request.if_unmodified_since) is not None
            and ifmatch is None
            and st.st_mtime > unmodsince.timestamp()
        ):
            return _FileResponseResult.PRE_CONDITION_FAILED

        # https://www.rfc-editor.org/rfc/rfc9110#section-13.1.2-2
        if (ifnonematch := request.if_none_match) is not None and self._etag_match(
            etag_value, ifnonematch, weak=True
        ):
            return _FileResponseResult.NOT_MODIFIED

        if (
            (modsince := request.if_modified_since) is not None
            and ifnonematch is None
            and st.st_mtime <= modsince.timestamp()
        ):
            return _FileResponseResult.NOT_MODIFIED

        return _FileResponseResult.SEND_FILE

    def _make_response(self, request: "BaseRequest", accept_encoding: str) -> tuple[
        _FileResponseResult,
        _FileReader | None,
        os.stat_result,
        str | None,
    ]:
        """Return the response result, io object, stat result, and encoding.

        If an uncompressed file is returned, the encoding is set to
        :py:data:`None`.

        This method should be called from a thread executor
        since it calls os.stat which may block.
        """
        if self._file_source is not None:
            st = self._file_source.stat
            response_result = self._check_preconditions(request, st)
            if response_result is not _FileResponseResult.SEND_FILE:
                return response_result, None, st, None
            try:
                fobj = self._file_source.borrow()
            except _FileSourceClosed:
                return _FileResponseResult.NOT_ACCEPTABLE, None, st, None
            return _FileResponseResult.SEND_FILE, fobj, st, None

        file_path, st, file_encoding = self._get_file_path_stat_encoding(
            accept_encoding
        )
        if not file_path:
            return _FileResponseResult.NOT_ACCEPTABLE, None, st, None

        response_result = self._check_preconditions(request, st)
        if response_result is not _FileResponseResult.SEND_FILE:
            return response_result, None, st, file_encoding

        fobj = file_path.open("rb")
        with suppress(OSError):
            # fstat() may not be available on all platforms
            # Once we open the file, we want the fstat() to ensure
            # the file has not changed between the first stat()
            # and the open().
            st = os.stat(fobj.fileno())
        return _FileResponseResult.SEND_FILE, fobj, st, file_encoding

    def _get_file_path_stat_encoding(
        self, accept_encoding: str
    ) -> tuple[pathlib.Path | None, os.stat_result, str | None]:
        file_path = self._path
        for file_extension, file_encoding in ENCODING_EXTENSIONS.items():
            if file_encoding not in accept_encoding:
                continue

            compressed_path = file_path.with_suffix(file_path.suffix + file_extension)
            with suppress(OSError):
                # Do not follow symlinks and ignore any non-regular files.
                st = compressed_path.lstat()
                if S_ISREG(st.st_mode):
                    return compressed_path, st, file_encoding

        # Fallback to the uncompressed file
        st = file_path.stat()
        return file_path if S_ISREG(st.st_mode) else None, st, None

    async def prepare(self, request: "BaseRequest") -> AbstractStreamWriter | None:
        if self._started:
            if self._preparing:
                # The earlier call was interrupted after starting the response.
                transport = request.transport
                if transport is not None:
                    transport.close()
                raise ConnectionResetError(
                    "Cannot prepare after an earlier prepare() was interrupted"
                )
            return await super().prepare(request)
        self._preparing = True
        writer = await self._prepare(request)
        self._preparing = False
        return writer

    async def _start(self, request: "BaseRequest") -> AbstractStreamWriter:
        # prepare() has set the status and headers for the file as it is now, and
        # a second attempt would build on them, so this can only be tried once.
        self._started = True
        return await super()._start(request)

    async def _prepare(self, request: "BaseRequest") -> AbstractStreamWriter | None:
        try:
            return await self._prepare_response(request)
        finally:
            if self._owns_file_source and self._file_source is not None:
                self._file_source.close()

    async def _prepare_response(
        self, request: "BaseRequest"
    ) -> AbstractStreamWriter | None:
        loop = asyncio.get_running_loop()
        # Encoding comparisons should be case-insensitive
        # https://www.rfc-editor.org/rfc/rfc9110#section-8.4.1
        accept_encoding = request.headers.get(hdrs.ACCEPT_ENCODING, "").lower()
        try:
            if self._file_source is not None:
                # Borrow immediately so cancellation cannot strand a reader
                # whose result was produced in an executor after the await.
                response_result, fobj, st, file_encoding = self._make_response(
                    request, accept_encoding
                )
            else:
                response_result, fobj, st, file_encoding = await loop.run_in_executor(
                    None, self._make_response, request, accept_encoding
                )
        except PermissionError:
            self.set_status(HTTPForbidden.status_code)
            return await super().prepare(request)
        except OSError:
            # Most likely to be FileNotFoundError or OSError for circular
            # symlinks in python >= 3.13, so respond with 404.
            self.set_status(HTTPNotFound.status_code)
            return await super().prepare(request)

        # Forbid special files like sockets, pipes, devices, etc.
        if response_result is _FileResponseResult.NOT_ACCEPTABLE:
            self.set_status(HTTPForbidden.status_code)
            return await super().prepare(request)

        if response_result is _FileResponseResult.PRE_CONDITION_FAILED:
            return await self._precondition_failed(request)

        if response_result is _FileResponseResult.NOT_MODIFIED:
            etag_value = f"{st.st_mtime_ns:x}-{st.st_size:x}"
            last_modified = st.st_mtime
            return await self._not_modified(request, etag_value, last_modified)

        assert fobj is not None
        try:
            return await self._prepare_open_file(request, fobj, st, file_encoding)
        finally:
            if isinstance(fobj, _FileBorrow):
                # Releasing a source borrow is cheap and keeps the
                # reference count deterministic for the last reader.
                fobj.close()
            else:
                # We do not await here because we do not want to wait
                # for the executor to finish before returning the response
                # so the connection can begin servicing another request
                # as soon as possible.
                close_future = loop.run_in_executor(None, fobj.close)
                # Hold a strong reference to the future to prevent it from being
                # garbage collected before it completes.
                _CLOSE_FUTURES.add(close_future)
                close_future.add_done_callback(_CLOSE_FUTURES.remove)

    async def _prepare_open_file(
        self,
        request: "BaseRequest",
        fobj: _FileReader,
        st: os.stat_result,
        file_encoding: str | None,
    ) -> AbstractStreamWriter | None:
        status = self._status
        file_size: int = st.st_size
        file_mtime: float = st.st_mtime
        count: int = file_size
        start: int | None = None
        etag_value = f"{st.st_mtime_ns:x}-{st.st_size:x}"

        # https://www.rfc-editor.org/info/rfc9110/#name-if-range
        if_range = request.if_range
        if isinstance(if_range, ETag):
            # https://www.rfc-editor.org/info/rfc9110/#section-13.1.5-12.1
            range_applies = not if_range.is_weak and if_range.value == etag_value
        elif if_range is not None:
            # https://www.rfc-editor.org/info/rfc9110/#section-13.1.5-10.2
            # Last-Modified is emitted as math.ceil(mtime), so the strong
            # comparison is against that same rounded value.
            range_applies = math.ceil(file_mtime) == if_range.timestamp()
        else:
            # A malformed validator can't match the current representation,
            # so only an absent header lets the Range through.
            range_applies = hdrs.IF_RANGE not in request.headers

        if range_applies:
            # If-Range header check:
            # condition = cached validator matches current representation.
            # return 206 if True else 200.
            # if False:
            #   Range header would not be processed, return 200
            # if True but Range header missing
            #   return 200
            try:
                rng = request.http_range
                start = rng.start
                end: int | None = rng.stop
            except ValueError:
                # https://tools.ietf.org/html/rfc7233:
                # A server generating a 416 (Range Not Satisfiable) response to
                # a byte-range request SHOULD send a Content-Range header field
                # with an unsatisfied-range value.
                # The complete-length in a 416 response indicates the current
                # length of the selected representation.
                #
                # Will do the same below. Many servers ignore this and do not
                # send a Content-Range header with HTTP 416
                self._headers[hdrs.CONTENT_RANGE] = f"bytes */{file_size}"
                self.set_status(HTTPRequestRangeNotSatisfiable.status_code)
                return await super().prepare(request)

            # If a range request has been made, convert start, end slice
            # notation into file pointer offset and count
            if start is not None:
                if start < 0 and end is None:  # return tail of file
                    start += file_size
                    if start < 0:
                        # if Range:bytes=-1000 in request header but file size
                        # is only 200, there would be trouble without this
                        start = 0
                    count = file_size - start
                else:
                    # rfc7233:If the last-byte-pos value is
                    # absent, or if the value is greater than or equal to
                    # the current length of the representation data,
                    # the byte range is interpreted as the remainder
                    # of the representation (i.e., the server replaces the
                    # value of last-byte-pos with a value that is one less than
                    # the current length of the selected representation).
                    count = (
                        min(end if end is not None else file_size, file_size) - start
                    )

                if start >= file_size:
                    # HTTP 416 should be returned in this case.
                    #
                    # According to https://tools.ietf.org/html/rfc7233:
                    # If a valid byte-range-set includes at least one
                    # byte-range-spec with a first-byte-pos that is less than
                    # the current length of the representation, or at least one
                    # suffix-byte-range-spec with a non-zero suffix-length,
                    # then the byte-range-set is satisfiable. Otherwise, the
                    # byte-range-set is unsatisfiable.
                    self._headers[hdrs.CONTENT_RANGE] = f"bytes */{file_size}"
                    self.set_status(HTTPRequestRangeNotSatisfiable.status_code)
                    return await super().prepare(request)

                status = HTTPPartialContent.status_code
                # Even though you are sending the whole file, you should still
                # return a HTTP 206 for a Range request.
                self.set_status(status)

        # If the Content-Type header is not already set, guess it based on the
        # extension of the request path. The encoding returned by guess_type
        #  can be ignored since the map was cleared above.
        if hdrs.CONTENT_TYPE not in self._headers:
            if sys.version_info >= (3, 13):
                guesser = CONTENT_TYPES.guess_file_type
            else:
                guesser = CONTENT_TYPES.guess_type
            content_type = guesser(self._path)[0] or FALLBACK_CONTENT_TYPE
            self.content_type = content_type
            if self._text_charset is not None and content_type.startswith("text/"):
                self.charset = self._text_charset

        if file_encoding:
            self._headers[hdrs.CONTENT_ENCODING] = file_encoding
            self._headers[hdrs.VARY] = hdrs.ACCEPT_ENCODING
            # Disable compression if we are already sending
            # a compressed file since we don't want to double
            # compress.
            self._compression = False

        self.etag = etag_value
        self.last_modified = file_mtime
        self.content_length = count

        self._headers[hdrs.ACCEPT_RANGES] = "bytes"

        if status == HTTPPartialContent.status_code:
            real_start = start
            assert real_start is not None
            self._headers[hdrs.CONTENT_RANGE] = (
                f"bytes {real_start}-{real_start + count - 1}/{file_size}"
            )

        # If we are sending 0 bytes calling sendfile() will throw a ValueError
        if count == 0 or must_be_empty_body(request.method, status):
            return await super().prepare(request)

        # be aware that start could be None or int=0 here.
        offset = start or 0

        return await self._sendfile(request, fobj, offset, count)
