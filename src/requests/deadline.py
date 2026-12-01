"""Wall-clock deadline support for a complete Requests operation."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from .exceptions import DeadlineExceeded


@dataclass
class DeadlineContext:
    """Shared deadline state used across redirects and streamed reads."""

    deadline: float
    started_at: float
    current_url: str | None = None
    stage: str = "request"
    clock: Callable[[], float] = time.monotonic

    def __post_init__(self) -> None:
        if isinstance(self.deadline, bool) or not isinstance(
            self.deadline, (int, float)
        ):
            raise TypeError(
                "Deadline must be an int, float, or None, not "
                f"{type(self.deadline).__name__}."
            )
        if self.deadline <= 0:
            raise ValueError("Deadline must be greater than zero.")

    @property
    def deadline_at(self) -> float:
        return self.started_at + self.deadline

    def elapsed(self) -> float:
        return max(0.0, self.clock() - self.started_at)

    def remaining(self) -> float:
        return max(0.0, self.deadline_at - self.clock())

    def begin_stage(self, url: str | None, stage: str) -> None:
        self.current_url = url
        self.stage = stage
        self.raise_if_expired()

    def stream_stage(self, url: str | None) -> DeadlineStage:
        return DeadlineStage(self, url, "streaming response body")

    def raise_if_expired(self) -> None:
        remaining = self.remaining()
        if remaining <= 0:
            raise DeadlineExceeded(self._message(remaining))

    def timeout_message(self) -> str:
        return self._message(self.remaining())

    def _message(self, remaining: float) -> str:
        url = self.current_url or "unknown URL"
        return (
            f"Overall deadline of {self.deadline:.3f}s exceeded while in "
            f"{self.stage} for {url} "
            f"(elapsed={self.elapsed():.3f}s, remaining={remaining:.3f}s)."
        )


class DeadlineStage:
    def __init__(self, context: DeadlineContext, url: str | None, stage: str) -> None:
        self.context = context
        self.url = url
        self.stage = stage

    def __enter__(self) -> DeadlineContext:
        self.context.begin_stage(self.url, self.stage)
        return self.context

    def __exit__(self, *args: object) -> None:
        if args == (None, None, None):
            self.context.raise_if_expired()
