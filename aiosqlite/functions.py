# Copyright Amethyst Reese
# Licensed under the MIT license

"""Bookkeeping for user-defined SQL function generations."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Mapping, Optional


FunctionKey = tuple[str, int]


class FunctionStage(str, Enum):
    """Lifecycle stage reached by a registration attempt.

    A failed update records the stage where it stopped.  Callers can use this
    to distinguish a request rejected before queueing from a call that SQLite
    itself refused, for example because an active statement still references
    the previous function definition.
    """

    VALIDATE = "validate"
    QUEUE = "queue"
    REGISTER = "register"
    VERIFY = "verify"
    COMPLETE = "complete"


class FunctionStatus(str, Enum):
    """Registration status of a single function generation."""

    PENDING = "pending"
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    FAILED = "failed"


@dataclass
class FunctionRegistration:
    """One attempt to register (or replace) a user-defined SQL function.

    ``attempt`` counts every call, while ``generation`` counts effective
    versions.  A failed attempt keeps the generation number it would have
    become; the same number is reused when a later attempt succeeds.  The
    ``status`` and ``active_generation`` fields say which generation is in
    effect, regardless of the attempt that produced it.
    """

    name: str
    num_params: int
    attempt: int
    generation: int
    func: Callable[..., Any]
    deterministic: bool
    status: FunctionStatus = FunctionStatus.PENDING
    stage: FunctionStage = FunctionStage.VALIDATE
    error: Optional[BaseException] = None
    error_type: Optional[str] = None
    active_generation: Optional[int] = None
    blocking_cursors: tuple[int, ...] = ()
    started_at: float = field(default_factory=time.monotonic)
    finished_at: Optional[float] = None
    sequence: int = 0

    @property
    def ok(self) -> bool:
        """Whether this generation is the one currently in effect."""

        return self.status is FunctionStatus.ACTIVE

    @property
    def effective_generation(self) -> Optional[int]:
        """The generation actually in effect after this attempt finished."""

        if self.status is FunctionStatus.ACTIVE:
            return self.generation
        return self.active_generation

    @property
    def failed_stage(self) -> Optional[FunctionStage]:
        """Stage at which this attempt stopped, or ``None`` if it succeeded."""

        return self.stage if self.status is FunctionStatus.FAILED else None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly snapshot of this registration."""

        return {
            "name": self.name,
            "num_params": self.num_params,
            "attempt": self.attempt,
            "generation": self.generation,
            "status": self.status.value,
            "stage": self.stage.value,
            "effective_generation": self.effective_generation,
            "active_generation": self.active_generation,
            "deterministic": self.deterministic,
            "error_type": self.error_type,
            "error": str(self.error) if self.error is not None else None,
            "blocking_cursors": list(self.blocking_cursors),
        }


def resolve_key(
    mapping: Mapping[FunctionKey, Any], name: str, num_params: Optional[int]
) -> Optional[FunctionKey]:
    """Resolve a function name (and optional arity) against a keyed mapping."""

    if num_params is not None:
        key = (name, int(num_params))
        return key if key in mapping else None

    keys = [key for key in mapping if key[0] == name]
    if not keys:
        return None
    if len(keys) == 1:
        return keys[0]

    # Ambiguous name: prefer the arity with the most parameters so the result
    # is deterministic.  Callers that care should pass ``num_params``.
    return max(keys, key=lambda key: key[1])


class FunctionRegistry:
    """Track generations of user-defined functions for a single connection."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._history: dict[FunctionKey, list[FunctionRegistration]] = {}
        self._active: dict[FunctionKey, int] = {}
        self._sequence = 0

    @staticmethod
    def key(name: str, num_params: int) -> FunctionKey:
        return (name, int(num_params))

    def start(
        self, name: str, num_params: int, func: Callable[..., Any], deterministic: bool
    ) -> FunctionRegistration:
        """Allocate the next generation for ``(name, num_params)``."""

        key = self.key(name, num_params)
        with self._lock:
            history = self._history.setdefault(key, [])
            active = self._active.get(key)
            if history and history[-1].status is FunctionStatus.PENDING:
                generation = max(item.generation for item in history) + 1
            else:
                generation = (active or 0) + 1
            self._sequence += 1
            registration = FunctionRegistration(
                name=name,
                num_params=int(num_params),
                attempt=len(history) + 1,
                generation=generation,
                func=func,
                deterministic=deterministic,
                active_generation=active,
                sequence=self._sequence,
            )
            history.append(registration)
            return registration

    def set_stage(
        self, registration: FunctionRegistration, stage: FunctionStage
    ) -> None:
        with self._lock:
            registration.stage = stage

    def succeed(self, registration: FunctionRegistration) -> None:
        """Mark a registration as the active generation."""

        key = self.key(registration.name, registration.num_params)
        with self._lock:
            previous = self._active.get(key)
            if previous is not None:
                for item in self._history.get(key, []):
                    if (
                        item.generation == previous
                        and item.status is FunctionStatus.ACTIVE
                    ):
                        item.status = FunctionStatus.SUPERSEDED

            registration.status = FunctionStatus.ACTIVE
            registration.stage = FunctionStage.COMPLETE
            registration.active_generation = registration.generation
            registration.error = None
            registration.error_type = None
            registration.blocking_cursors = ()
            registration.finished_at = time.monotonic()
            self._active[key] = registration.generation

    def fail(
        self,
        registration: FunctionRegistration,
        error: BaseException,
        stage: FunctionStage,
        blocking_cursors: tuple[int, ...] = (),
    ) -> None:
        """Mark a registration as failed without changing the active generation."""

        key = self.key(registration.name, registration.num_params)
        with self._lock:
            registration.status = FunctionStatus.FAILED
            registration.stage = stage
            registration.error = error
            registration.error_type = type(error).__name__
            registration.active_generation = self._active.get(key)
            registration.blocking_cursors = tuple(blocking_cursors)
            registration.finished_at = time.monotonic()

    def snapshot(self) -> dict[FunctionKey, int]:
        """Return a copy of the currently active generation per function."""

        with self._lock:
            return dict(self._active)

    def active_generation(
        self, name: str, num_params: Optional[int] = None
    ) -> Optional[int]:
        with self._lock:
            key = self._resolve(name, num_params)
            return None if key is None else self._active.get(key)

    def active(
        self, name: str, num_params: Optional[int] = None
    ) -> Optional[FunctionRegistration]:
        with self._lock:
            key = self._resolve(name, num_params)
            if key is None:
                return None
            generation = self._active.get(key)
            for item in self._history.get(key, []):
                if (
                    item.generation == generation
                    and item.status is FunctionStatus.ACTIVE
                ):
                    return item
            return None

    def latest(
        self, name: str, num_params: Optional[int] = None
    ) -> Optional[FunctionRegistration]:
        """Return the most recent registration attempt, successful or not."""

        with self._lock:
            key = self._resolve(name, num_params)
            if key is None:
                return None
            history = self._history.get(key, [])
            return history[-1] if history else None

    def versions(
        self, name: str, num_params: Optional[int] = None
    ) -> tuple[FunctionRegistration, ...]:
        with self._lock:
            key = self._resolve(name, num_params)
            if key is None:
                return ()
            return tuple(self._history.get(key, []))

    def keys(self) -> tuple[FunctionKey, ...]:
        with self._lock:
            return tuple(self._history)

    def _resolve(self, name: str, num_params: Optional[int]) -> Optional[FunctionKey]:
        if num_params is not None:
            key = self.key(name, num_params)
            return key if key in self._history else None

        keys = [key for key in self._history if key[0] == name]
        if not keys:
            return None
        if len(keys) == 1:
            return keys[0]

        # Ambiguous name: prefer a key with an active generation, then the
        # most recently touched key.
        return max(
            keys,
            key=lambda key: (
                self._active.get(key, 0) > 0,
                max(item.sequence for item in self._history[key]),
            ),
        )
