"""Read budgets for budgeted cache-region batch probes.

A :class:`ReadBudget` caps how many backend reads a single
:meth:`dogpile.cache.region.CacheRegion.get_multi` probe may perform.
The budget is an ordinary mutable object that is passed explicitly as the
``read_budget`` keyword through the proxy chain (and is also exposed through
:func:`current_read_budget` for proxies whose ``get_multi`` signature does
not forward keyword arguments).

A proxy that splits the requested keys into groups charges one budget unit
for every group it actually forwards to the next backend.  When the budget is
exhausted the proxy stops issuing reads, records the keys that were not
probed on :attr:`ReadBudget.remaining_keys` ("handing the remaining keys
back"), and returns the values already produced.  Because a unit is charged
only immediately before a real downstream call, the budget's ``used`` count
always matches the number of underlying multi-read calls that actually
traversed the proxy chain.

.. versionadded:: 1.5.1

"""

from __future__ import annotations

from collections.abc import Iterable
from collections.abc import Iterator
from contextlib import contextmanager
import contextvars
import inspect
from typing import Any
from typing import Sequence

from .api import NO_VALUE

__all__ = [
    "BatchReadResult",
    "ReadBudget",
    "ReadBudgetExhausted",
    "active_read_budget",
    "backend_multi_call",
    "current_read_budget",
]

#: Holds the budget of the batch probe currently executing on this thread.
_active_read_budget: contextvars.ContextVar[ReadBudget | None] = (
    contextvars.ContextVar("dogpile_cache_read_budget", default=None)
)

#: Keyword names accepted by budget-aware backend/proxy ``get_multi`` hooks.
_BUDGET_KEYWORD_NAMES = (
    "read_budget",
    "budget",
    "read_quota",
    "read_limit",
    "quota",
)


class ReadBudgetExhausted(RuntimeError):
    """Raised when a read is charged against an exhausted :class:`ReadBudget`."

    The cooperative batch-probe flow normally signals exhaustion with
    :meth:`ReadBudget.try_charge` returning ``False`` instead of raising.
    """


class ReadBudget:
    """A cooperative counter and cap for backend reads during one batch probe.

    :param limit: Maximum number of backend reads (for example grouped
        ``get_multi`` calls) allowed for the probe.  ``None`` means no cap.
    :param max_reads: Alternative name for ``limit``.
    :param read_limit: Alternative name for ``limit``.
    :param name: Optional label used in repr and error messages.

    The budget starts with zero reads consumed and an empty
    :attr:`remaining_keys` list.  Grouping proxies call
    :meth:`try_charge` before each downstream read and use
    :meth:`hand_back` to report keys that could not be probed.
    """

    def __init__(
        self,
        limit: int | None = None,
        *,
        max_reads: int | None = None,
        read_limit: int | None = None,
        name: str | None = None,
    ) -> None:
        resolved = (
            limit
            if limit is not None
            else max_reads if max_reads is not None else read_limit
        )
        if resolved is not None:
            resolved = int(resolved)
            if resolved < 0:
                raise ValueError("read budget limit must be non-negative")

        self.limit: int | None = resolved
        self.name = name
        self.used: int = 0
        """Number of reads that have actually been charged."""
        self.remaining_keys: list[Any] = []
        """Keys handed back because the budget ran out before they were read."""

    @property
    def max_reads(self) -> int | None:
        """Alias for :attr:`limit`."""
        return self.limit

    @property
    def read_limit(self) -> int | None:
        """Alias for :attr:`limit`."""
        return self.limit

    @property
    def read_count(self) -> int:
        """Alias for :attr:`used`."""
        return self.used

    @property
    def consumed(self) -> int:
        """Alias for :attr:`used`."""
        return self.used

    @property
    def count(self) -> int:
        """Alias for :attr:`used`."""
        return self.used

    @property
    def remaining(self) -> int | None:
        """Number of reads still available, or ``None`` for an unlimited budget."""
        if self.limit is None:
            return None
        return max(0, self.limit - self.used)

    @property
    def exhausted(self) -> bool:
        """Return ``True`` once no further read can be charged."""
        return self.limit is not None and self.used >= self.limit

    def can_read(self, reads: int = 1) -> bool:
        """Return whether ``reads`` more backend reads fit within the budget."""
        if reads < 0:
            raise ValueError("reads must be non-negative")
        if self.limit is None:
            return True
        return self.used + reads <= self.limit

    def try_charge(self, reads: int = 1) -> bool:
        """Reserve ``reads`` backend reads if the budget allows it.

        Returns ``True`` and increments :attr:`used` when the charge fits;
        otherwise returns ``False`` and leaves the budget unchanged.
        """
        if not self.can_read(reads):
            return False
        self.used += reads
        return True

    def charge(self, reads: int = 1) -> None:
        """Charge ``reads`` backend reads, raising if the budget is exhausted."""
        if not self.try_charge(reads):
            raise ReadBudgetExhausted(
                "read budget%sexhausted: limit=%r, used=%r, requested=%r"
                % (
                    " %r " % self.name if self.name else " ",
                    self.limit,
                    self.used,
                    reads,
                )
            )

    def hand_back(self, keys: Iterable[Any]) -> None:
        """Record ``keys`` as unprobed keys returned to the caller."""
        self.remaining_keys.extend(keys)

    def reset(self) -> None:
        """Clear consumed reads and handed-back keys."""
        self.used = 0
        self.remaining_keys.clear()

    def __repr__(self) -> str:
        return "ReadBudget(limit=%r, used=%r, remaining_keys=%d)" % (
            self.limit,
            self.used,
            len(self.remaining_keys),
        )


class BatchReadResult(list):
    """Values of a budgeted batch probe, aligned to the requested keys.

    Behaves exactly like the plain list returned by
    :meth:`dogpile.cache.region.CacheRegion.get_multi`; positions for keys
    that were not probed because the budget ran out hold :data:`NO_VALUE`.
    Additional attributes describe the budget and the keys handed back.
    """

    def __init__(
        self,
        values: Iterable[Any] = (),
        *,
        requested_keys: Iterable[Any] = (),
        probed_keys: Iterable[Any] | None = None,
        remaining_keys: Iterable[Any] = (),
        budget: ReadBudget | None = None,
    ) -> None:
        super().__init__(values)
        self.requested_keys: list[Any] = list(requested_keys)
        """All keys submitted to the probe, in order."""
        self.keys: list[Any] = self.requested_keys
        """Alias for :attr:`requested_keys`."""
        self.remaining_keys: list[Any] = list(remaining_keys)
        """Keys that were not probed because the budget was exhausted."""
        if probed_keys is None:
            remaining = set(self.remaining_keys)
            self.probed_keys: list[Any] = [
                key for key in self.requested_keys if key not in remaining
            ]
        else:
            self.probed_keys = list(probed_keys)
        """Keys that were actually sent to the backend chain."""
        self.budget = budget
        """The :class:`ReadBudget` used by the probe, if any."""

    def hit_items(self) -> list[tuple[Any, Any]]:
        """Return ``(key, value)`` pairs for positions that produced a hit."""
        return [
            (key, value)
            for key, value in zip(self.requested_keys, self)
            if value is not NO_VALUE
        ]

    @property
    def hits(self) -> dict[Any, Any]:
        """Mapping of requested key to cached payload for produced hits."""
        return dict(self.hit_items())

    def as_dict(self) -> dict[Any, Any]:
        """Return the aligned results as a ``{key: value}`` mapping."""
        return dict(zip(self.requested_keys, self))


def current_read_budget() -> ReadBudget | None:
    """Return the budget active for the current batch probe, if any.

    This lets proxy implementations cooperate with a budget even when their
    overridden ``get_multi`` method does not accept the ``read_budget``
    keyword.
    """
    return _active_read_budget.get()


@contextmanager
def active_read_budget(budget: ReadBudget | None) -> Iterator[None]:
    """Make ``budget`` visible to :func:`current_read_budget` for a call."""
    token = _active_read_budget.set(budget)
    try:
        yield
    finally:
        _active_read_budget.reset(token)


def _budget_keyword(func: Any) -> str | None:
    """Return the budget keyword name accepted by ``func``, if any."""
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return "read_budget"

    parameters = signature.parameters
    for name in _BUDGET_KEYWORD_NAMES:
        parameter = parameters.get(name)
        if parameter is not None and parameter.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return name

    if any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values()
    ):
        return "read_budget"

    return None


def backend_multi_call(
    backend: Any,
    method_name: str,
    keys: Iterable[Any],
    budget: ReadBudget | None,
) -> Sequence[Any]:
    """Invoke a backend/proxy multi-read, propagating ``budget`` when supported.

    When ``budget`` is ``None`` the method is called with exactly the keys,
    preserving the historical calling convention.  Otherwise the budget is
    passed under the keyword name the target method declares (defaulting to
    ``read_budget``); methods with the legacy ``(keys)`` signature are called
    without the extra keyword and can still observe the active budget via
    :func:`current_read_budget`.
    """
    method = getattr(backend, method_name)
    if budget is None:
        return method(keys)

    keyword_name = _budget_keyword(method)
    if keyword_name is None:
        return method(keys)
    return method(keys, **{keyword_name: budget})
