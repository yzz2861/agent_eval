# Copyright Amethyst Reese
# Licensed under the MIT license

from __future__ import annotations

from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from .core import Connection


class Blob:
    """Async proxy for a standard library :class:`sqlite3.Blob` handle."""

    def __init__(self, conn: "Connection", blob: Any) -> None:
        self._conn = conn
        self._blob = blob

    async def _execute(self, fn, *args, **kwargs):
        """Execute the given function on the shared connection's thread."""
        return await self._conn._execute(fn, *args, **kwargs)

    async def read(self, length: int = -1) -> bytes:
        """Read up to ``length`` bytes from the current position."""
        return await self._execute(self._blob.read, length)

    async def write(self, data: Any) -> None:
        """Write ``data`` at the current position."""
        await self._execute(self._blob.write, data)

    async def seek(self, offset: int, origin: int = 0) -> None:
        """Move the handle to ``offset`` relative to ``origin``."""
        await self._execute(self._blob.seek, offset, origin)

    async def tell(self) -> int:
        """Return the current position of the handle."""
        return await self._execute(self._blob.tell)

    async def close(self) -> None:
        """Close the blob handle and release its SQLite resources."""
        await self._execute(self._blob.close)

    async def __aenter__(self) -> "Blob":
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()
