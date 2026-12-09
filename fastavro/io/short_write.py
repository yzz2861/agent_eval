"""Adapters for output objects that may confirm short writes.

A Python file-like object is allowed to return fewer bytes than requested.
The Avro writers traditionally ignore that return value, which is safe for
ordinary local files but not for remote or controlled sinks.  This adapter
turns a short write into the remainder of the same logical write without
buffering the complete payload.
"""

from __future__ import annotations

from typing import Any, Callable, Optional


class ShortWriteError(OSError):
    """A short-writing output made no progress or returned an invalid count."""


class ShortWriteOutput:
    """Write all bytes to target while respecting confirmed write counts."""

    def __init__(
        self,
        target: Any,
        max_write_size: Optional[int] = None,
        observer: Optional[Callable[[memoryview], None]] = None,
    ) -> None:
        if max_write_size is not None and max_write_size <= 0:
            raise ValueError("max_write_size must be positive")
        self._target = target
        self._max_write_size = max_write_size
        self._observer = observer
        self.confirmed_offset = 0
        self.write_call_count = 0
        self.last_error: Optional[BaseException] = None

    @property
    def target(self) -> Any:
        return self._target

    @property
    def max_write_size(self) -> Optional[int]:
        return self._max_write_size

    def write(self, data: Any) -> int:
        view = memoryview(data)
        requested_size = len(view)
        sent_size = 0

        while sent_size < requested_size:
            chunk = view[sent_size:]
            if self._max_write_size is not None:
                chunk = chunk[: self._max_write_size]
            chunk_size = len(chunk)

            try:
                accepted_size = self._target.write(chunk)
            except Exception as exc:
                self.last_error = exc
                raise

            if accepted_size is None:
                accepted_size = chunk_size

            if (
                isinstance(accepted_size, bool)
                or not isinstance(accepted_size, int)
                or accepted_size <= 0
                or accepted_size > chunk_size
            ):
                raise ShortWriteError(
                    "short-write output returned invalid confirmed length "
                    + repr(accepted_size)
                    + " for "
                    + str(chunk_size)
                    + " bytes"
                )

            confirmed_chunk = chunk[:accepted_size]
            self.confirmed_offset += accepted_size
            self.write_call_count += 1
            if self._observer is not None:
                self._observer(confirmed_chunk)

            sent_size += accepted_size

        return requested_size

    def flush(self) -> Any:
        flush = getattr(self._target, "flush", None)
        if callable(flush):
            return flush()
        return None

    def seekable(self) -> bool:
        seekable = getattr(self._target, "seekable", None)
        if not callable(seekable):
            return False
        try:
            return bool(seekable())
        except Exception:
            return False

    def readable(self) -> bool:
        readable = getattr(self._target, "readable", None)
        if not callable(readable):
            return False
        try:
            return bool(readable())
        except Exception:
            return False

    def writable(self) -> bool:
        writable = getattr(self._target, "writable", None)
        if not callable(writable):
            return True
        try:
            return bool(writable())
        except Exception:
            return True

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target, name)
