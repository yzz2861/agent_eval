"""Optional hook call compensation protocol."""

from __future__ import annotations

from collections.abc import Callable
from typing import final
from typing import Generic
from typing import Protocol
from typing import runtime_checkable
from typing import TypeVar


ResultType = TypeVar("ResultType")


@runtime_checkable
class SupportsRollback(Protocol):
    """A hook result that can undo the work represented by the result."""

    def rollback(self) -> None: ...


@final
class Compensation(Generic[ResultType]):
    """A hook result paired with a function that undoes its work.

    Returning a :class:`Compensation` from a non-wrapper hook implementation
    registers ``rollback`` for the current hook call. If the call later fails,
    pluggy invokes rollbacks in the reverse order in which their hook
    implementations completed.
    """

    __slots__ = ("result", "rollback")

    def __init__(
        self,
        result: ResultType,
        rollback: Callable[[], None],
    ) -> None:
        self.result = result
        self.rollback = rollback


__all__ = ["Compensation", "SupportsRollback"]
