"""
Explicit resource budgets for hook calls.

A :class:`HookCallBudget` caps how much declared work a single hook call
may spend on *optional* (skippable) hook implementations. Hook
implementations declare their estimated ``cost`` and whether they are
``skippable`` via :class:`~pluggy.HookimplMarker`; the host calls the hook
with :meth:`HookCaller.call_with_budget
<pluggy.HookCaller.call_with_budget>`.

Accounting rules:

- Every implementation which is entered charges its declared ``cost`` to
  the budget, attributed to its own :class:`~pluggy.HookImpl` via a
  :class:`HookImplRecord`. Charges are estimates: they are not refunded
  when an implementation raises.
- Wrappers (``wrapper=True``/``hookwrapper=True``) are charged once, when
  their setup runs; the teardown phase is not metered separately.
- A skippable implementation whose declared cost does not fit the
  remaining budget is not executed and recorded with
  :attr:`SkipReason.BUDGET_EXHAUSTED`. Non-skippable implementations
  always run, even if that pushes :attr:`HookCallBudget.spent` past
  ``limit`` -- the budget caps optional work, not mandatory work.
- When a ``firstresult`` hook obtains a result, the remaining
  implementations are recorded with :attr:`SkipReason.FIRSTRESULT`, so the
  host can tell "skipped for lack of budget" apart from "skipped because
  the call was already complete" -- in particular when one implementation
  consumed the last of the budget *and* produced the result.
- Nested hook calls are *not* charged to the budget of the outer call
  implicitly: each call accounts to the budget object passed to it. To
  charge nested calls to the same request budget, pass the same
  :class:`HookCallBudget` instance down (it is mutable and not
  thread-safe).
"""

from __future__ import annotations

import enum
from typing import Final
from typing import final

from ._impl import HookImpl


@final
class SkipReason(enum.Enum):
    """Why a hook implementation did not run during a budgeted hook call."""

    #: The remaining budget could not afford the declared cost of the
    #: implementation.
    BUDGET_EXHAUSTED = "budget_exhausted"
    #: A ``firstresult`` hook call already obtained a result from an
    #: earlier implementation.
    FIRSTRESULT = "firstresult"


@final
class HookImplRecord:
    """Bookkeeping entry for one hook implementation of a budgeted call.

    One record is created per hook implementation considered for the call,
    in the order the implementations were considered (wrappers first).
    """

    __slots__ = ("cost_charged", "hookimpl", "skip_reason")

    def __init__(
        self,
        hookimpl: HookImpl,
        cost_charged: float,
        skip_reason: SkipReason | None,
    ) -> None:
        """:meta private:"""
        #: The hook implementation this record is about.
        self.hookimpl: Final = hookimpl
        #: The cost charged to the budget for this implementation;
        #: ``0.0`` when the implementation was skipped.
        self.cost_charged: Final = cost_charged
        #: Why the implementation did not run, or ``None`` if it ran.
        self.skip_reason: Final = skip_reason

    @property
    def executed(self) -> bool:
        """Whether the implementation ran (``True``) or was skipped
        (``False``)."""
        return self.skip_reason is None

    def __repr__(self) -> str:
        if self.skip_reason is None:
            detail = f"executed, cost_charged={self.cost_charged!r}"
        else:
            detail = f"skipped, skip_reason={self.skip_reason.name}"
        return f"<HookImplRecord plugin_name={self.hookimpl.plugin_name!r} {detail}>"


@final
class HookCallBudget:
    """An explicit resource allowance for hook calls.

    :param limit:
        The total allowance. Skippable hook implementations run only while
        their declared ``cost`` fits the remaining allowance.

    Meant to govern a single request/operation, but may be shared across
    several (nested) hook calls to account them together. Not thread-safe.

    .. versionadded:: 1.8
    """

    __slots__ = ("_spent", "limit", "records")

    def __init__(self, limit: float) -> None:
        if limit < 0:
            raise ValueError(f"budget limit must be non-negative, got {limit!r}")
        #: The total allowance.
        self.limit: Final = limit
        self._spent = 0.0
        #: Per-implementation bookkeeping for the governed calls, see
        #: :class:`HookImplRecord`.
        self.records: Final[list[HookImplRecord]] = []

    @property
    def spent(self) -> float:
        """The total cost charged so far.

        May exceed :attr:`limit`: non-skippable implementations always run
        and always charge their declared cost.
        """
        return self._spent

    @property
    def remaining(self) -> float:
        """The allowance left for further implementations (may be negative)."""
        return self.limit - self._spent

    @property
    def exhausted(self) -> bool:
        """Whether no allowance remains."""
        return self.remaining <= 0

    def affords(self, cost: float) -> bool:
        """Whether ``cost`` still fits in the remaining allowance.

        An implementation whose cost equals the remaining allowance exactly
        still runs -- it takes the last of the budget.
        """
        return cost <= self.remaining

    def _charge(self, hookimpl: HookImpl, cost: float) -> None:
        self._spent += cost
        self.records.append(HookImplRecord(hookimpl, cost, None))

    def _skip(self, hookimpl: HookImpl, reason: SkipReason) -> None:
        self.records.append(HookImplRecord(hookimpl, 0.0, reason))

    def __repr__(self) -> str:
        return f"<HookCallBudget limit={self.limit!r} spent={self._spent!r}>"
