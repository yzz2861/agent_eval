"""Explicit end-to-end time budgets shared across client requests."""

import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from .client_exceptions import EndToEndBudgetExceeded

__all__ = ("BudgetPhase", "EndToEndBudget")


@dataclass(frozen=True)
class BudgetPhase:
    """Timing of a single phase recorded against an EndToEndBudget."""

    name: str
    started: float
    ended: float

    @property
    def duration(self) -> float:
        """Seconds the phase took on the budget clock."""
        return self.ended - self.started


class EndToEndBudget:
    """An explicit end-to-end time budget with a single absolute deadline.

    One budget can be shared by several requests -- for example a middleware
    that issues a sub-request before forwarding the original one -- so every
    request is charged against the same clock instead of stacking
    independent per-request timeouts.  The deadline is fixed at creation
    time; reusing a pooled connection or starting another request never
    restarts the clock.
    """

    __slots__ = ("_clock", "_deadline", "_phases", "_record_phases", "_total")

    def __init__(
        self,
        total: float,
        *,
        record_phases: bool = False,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if total <= 0:
            raise ValueError(
                f"total budget must be a positive number of seconds, got {total!r}"
            )
        self._clock = time.monotonic if clock is None else clock
        self._total = float(total)
        self._deadline = self._clock() + self._total
        self._record_phases = record_phases
        self._phases: list[BudgetPhase] = []

    def __repr__(self) -> str:
        return (
            f"<EndToEndBudget total={self._total:.3f} "
            f"remaining={self.remaining:.3f}>"
        )

    @property
    def total(self) -> float:
        """The full budget in seconds."""
        return self._total

    @property
    def deadline(self) -> float:
        """Absolute point on the budget clock when the money runs out."""
        return self._deadline

    @property
    def remaining(self) -> float:
        """Seconds left before the deadline, never negative."""
        return max(0.0, self._deadline - self._clock())

    @property
    def expired(self) -> bool:
        """Whether the deadline has been reached."""
        return self._clock() >= self._deadline

    @property
    def phases(self) -> tuple[BudgetPhase, ...]:
        """Phase timings recorded so far, in recording order."""
        return tuple(self._phases)

    @contextmanager
    def track(self, phase: str) -> Iterator[None]:
        """Record the duration of *phase* against the budget clock.

        Timings are only recorded when the budget was created with
        record_phases=True; otherwise this is a no-op.
        """
        if not self._record_phases:
            yield
            return
        started = self._clock()
        try:
            yield
        finally:
            self._phases.append(BudgetPhase(phase, started, self._clock()))

    def raise_if_expired(self) -> None:
        """Raise EndToEndBudgetExceeded if the deadline has been reached."""
        if self.expired:
            raise self.exceeded()

    def exceeded(self) -> EndToEndBudgetExceeded:
        """Build the exhaustion exception with the current attribution."""
        return EndToEndBudgetExceeded(self)

    def describe(self) -> str:
        """Human-readable breakdown of where the budget was spent."""
        elapsed = self._total - self.remaining
        if not self._phases:
            return (
                f"{elapsed:.3f}s elapsed; phase timings not recorded "
                "(create the budget with record_phases=True to attribute time)"
            )
        totals: dict[str, float] = {}
        for phase in self._phases:
            totals[phase.name] = totals.get(phase.name, 0.0) + phase.duration
        breakdown = ", ".join(
            f"{name}={duration:.3f}s" for name, duration in totals.items()
        )
        return f"{elapsed:.3f}s elapsed; consumed by {breakdown}"
