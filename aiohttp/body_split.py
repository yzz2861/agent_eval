"""Explicit, lag-bounded splitting of a client response body.

The original StreamReader remains the primary reader. A second, independent
reader receives the same bytes through a chunk hook. The secondary reader is
detached when its unread backlog exceeds the configured byte budget; the
primary reader's streaming and EOF behavior is unchanged.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from .base_protocol import BaseProtocol
from .client_exceptions import BodySplitError, BodySplitLagExceeded
from .helpers import DEFAULT_CHUNK_SIZE
from .streams import EMPTY_PAYLOAD, EmptyStreamReader, StreamReader

if TYPE_CHECKING:
    from .client_reqrep import ClientResponse

__all__ = ("BodySplit", "BodySplitError", "BodySplitLagExceeded")


class _BranchProtocol(BaseProtocol):
    """Minimal flow-control protocol for an in-memory split branch."""

    __slots__ = ()

    @property
    def connected(self) -> bool:
        return True

    def pause_reading(self) -> None:
        return None

    def resume_reading(self, resume_parser: bool = True) -> None:
        return None


class BodySplit:
    """A primary response stream and one independently paced validation branch.

    Instances are created with ClientResponse.split_body or
    StreamReader.split_body; user code should not construct them directly.
    """

    __slots__ = (
        "_source",
        "_loop",
        "max_lag",
        "validator_name",
        "disk",
        "validator",
        "_active",
        "_closed",
        "_hooks_installed",
        "_lag_exceeded",
        "_drained",
        "_original_chunk_hook",
        "_eof_watcher",
    )

    def __init__(
        self,
        source: StreamReader,
        *,
        max_lag: int,
        validator_name: str = "validator",
    ) -> None:
        if isinstance(max_lag, bool) or not isinstance(max_lag, int):
            raise TypeError("max_lag must be an integer number of bytes")
        if max_lag < 0:
            raise ValueError("max_lag must be non-negative")

        self._source = source
        self._loop = asyncio.get_running_loop()
        self.max_lag = max_lag
        self.validator_name = validator_name
        self.disk: StreamReader = source
        self.validator = StreamReader(
            _BranchProtocol(self._loop),
            DEFAULT_CHUNK_SIZE,
            loop=self._loop,
        )
        self._active = True
        self._closed = False
        self._hooks_installed = False
        self._lag_exceeded: asyncio.Future[BodySplitLagExceeded] = (
            self._loop.create_future()
        )
        self._drained = asyncio.Event()
        self._original_chunk_hook = source._on_chunk_received
        self._eof_watcher: asyncio.Task[None] | None = None

        if source is EMPTY_PAYLOAD or isinstance(source, EmptyStreamReader):
            self._active = False
            self.validator.feed_eof()
            return

        source._on_chunk_received = self._on_chunk_received
        source.on_exception(self._on_source_exception)
        source.on_eof(self._on_source_eof)
        self._hooks_installed = True
        self._eof_watcher = self._loop.create_task(self._watch_source_eof())

    def __iter__(self) -> Iterator[StreamReader]:
        return iter((self.disk, self.validator))

    @property
    def readers(self) -> tuple[StreamReader, StreamReader]:
        """The primary/disk reader and the lag-bounded validator reader."""
        return (self.disk, self.validator)

    @property
    def lag_bytes(self) -> int:
        """Bytes currently queued for the validator but not yet consumed."""
        return self.validator._size

    @property
    def lag_exceeded(self) -> bool:
        """Return True if the validator was removed for exceeding budget."""
        return self._lag_exceeded.done()

    async def wait_for_lag_exceeded(self) -> BodySplitLagExceeded:
        """Wait until the validator is removed for exceeding its byte budget."""
        return await self._lag_exceeded

    async def aclose(self) -> None:
        """Detach the split hooks and stop its internal EOF watcher."""
        self.close()
        if self._eof_watcher is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._eof_watcher

    def close(self) -> None:
        """Detach the split without closing the owned response connection."""
        if self._closed:
            return
        self._closed = True
        self._active = False

        self._remove_hooks()

        if self._eof_watcher is not None:
            self._eof_watcher.cancel()

        if self.validator.exception() is None and not self.validator.is_eof():
            self.validator.set_exception(BodySplitError("Body split was closed"))

    def _remove_hooks(self) -> None:
        if not self._hooks_installed:
            return
        current_hook = self._source._on_chunk_received
        if (
            getattr(current_hook, "__self__", None) is self
            and getattr(current_hook, "__func__", None) is BodySplit._on_chunk_received
        ):
            self._source._on_chunk_received = self._original_chunk_hook
        with contextlib.suppress(ValueError):
            self._source._exception_callbacks.remove(self._on_source_exception)
        self._hooks_installed = False

    async def __aenter__(self) -> BodySplit:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    def _on_source_eof(self) -> None:
        if self._source.at_eof():
            self._drained.set()

    def _on_source_exception(self, exc: BaseException) -> None:
        if not self._active or self._closed:
            return
        self._detach_validator(exc, lag_exceeded=False)

    async def _on_chunk_received(self, chunk: bytes) -> None:
        original_hook = self._original_chunk_hook
        if original_hook is not None:
            await original_hook(chunk)

        if self._closed or not self._active:
            return

        self.validator.feed_data(chunk)
        lag_bytes = self.validator._size
        if lag_bytes > self.max_lag:
            error = BodySplitLagExceeded(
                self.validator_name,
                lag_bytes,
                self.max_lag,
            )
            self._detach_validator(error, lag_exceeded=True)

        if self._source.at_eof():
            self._drained.set()

    def _detach_validator(
        self,
        exc: BaseException,
        *,
        lag_exceeded: bool,
    ) -> None:
        if not self._active:
            return
        self._active = False

        if lag_exceeded and not self._lag_exceeded.done():
            assert isinstance(exc, BodySplitLagExceeded)
            self._lag_exceeded.set_result(exc)

        self.validator._buffer.clear()
        self.validator._buffer_offset = 0
        self.validator._size = 0
        self.validator.set_exception(exc)
        self._drained.set()

        self._remove_hooks()

        if self._eof_watcher is not None:
            self._eof_watcher.cancel()

    async def _watch_source_eof(self) -> None:
        try:
            await self._source.wait_eof()
            while self._active and not self._source.at_eof():
                await self._drained.wait()
                self._drained.clear()

            if self._active and not self._closed and self._source.at_eof():
                self.validator.feed_eof()
                self._remove_hooks()
        except asyncio.CancelledError:
            raise
        except Exception:
            # A source failure is delivered to the validator by the stream's
            # exception callback; the watcher only handles clean EOF.
            pass


def split_response_body(
    response: ClientResponse,
    *,
    max_lag: int,
    validator_name: str = "validator",
) -> BodySplit:
    """Create an explicit body split for a started client response."""
    return BodySplit(
        response.content,
        max_lag=max_lag,
        validator_name=validator_name,
    )
