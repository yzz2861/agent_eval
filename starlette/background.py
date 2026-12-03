from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from enum import StrEnum
from typing import Any, ParamSpec, TypeAlias

from starlette._utils import is_async_callable
from starlette.concurrency import run_in_threadpool

P = ParamSpec("P")


class BackgroundTaskTrigger(StrEnum):
    """The response outcome that makes a background task eligible to run."""

    ALWAYS = "always"
    COMPLETE = "complete"
    DISCONNECT = "disconnect"
    ERROR = "error"

    # Readable aliases for callers that describe the outcome instead of the trigger.
    ANY = "always"
    ON_COMPLETE = "complete"
    BODY_COMPLETE = "complete"
    ON_BODY_COMPLETE = "complete"
    RESPONSE_COMPLETE = "complete"
    RESPONSE_SENT = "complete"
    ON_RESPONSE_COMPLETE = "complete"
    ON_RESPONSE_SENT = "complete"
    SUCCESS = "complete"
    ON_SUCCESS = "complete"
    SENT = "complete"
    BODY_SENT = "complete"
    DELIVERED = "complete"
    COMPLETED = "complete"
    FINISHED = "complete"
    CLIENT_DISCONNECT = "disconnect"
    ON_DISCONNECT = "disconnect"
    ON_CLIENT_DISCONNECT = "disconnect"
    DISCONNECTED = "disconnect"
    SEND_ERROR = "error"
    ON_ERROR = "error"
    ON_SEND_ERROR = "error"
    EXCEPTION = "error"
    ON_EXCEPTION = "error"
    FAILED = "error"
    FAILURE = "error"
    ON_FAILURE = "error"
    SEND_FAILED = "error"


BackgroundTaskEvent = BackgroundTaskTrigger
BackgroundTaskOutcome = BackgroundTaskTrigger


BackgroundTaskTriggerInput: TypeAlias = (
    BackgroundTaskTrigger
    | str
    | Callable[[BackgroundTaskTrigger], bool]
    | Collection[BackgroundTaskTrigger | str]
    | None
)


def _normalize_trigger(trigger: BackgroundTaskTriggerInput) -> BackgroundTaskTriggerInput:
    if trigger is None or isinstance(trigger, BackgroundTaskTrigger):
        return trigger
    if isinstance(trigger, str):
        normalized = trigger.strip().lower().replace("-", "_").replace(" ", "_")
        try:
            return BackgroundTaskTrigger[normalized.upper()]
        except KeyError:
            try:
                return BackgroundTaskTrigger(normalized)
            except ValueError:
                raise ValueError(f"Unknown background task trigger: {trigger!r}") from None
    if callable(trigger):
        return trigger
    if isinstance(trigger, Collection):
        normalized_triggers = {_normalize_trigger(item) for item in trigger}
        if BackgroundTaskTrigger.ALWAYS in normalized_triggers:
            return BackgroundTaskTrigger.ALWAYS
        return frozenset(normalized_triggers)
    raise TypeError(f"Invalid background task trigger: {trigger!r}")


def _trigger_matches(trigger: BackgroundTaskTriggerInput, outcome: BackgroundTaskTrigger) -> bool:
    if trigger is None:
        # The historical default runs after a completed response or a disconnect,
        # but not after an unexpected send failure.
        return outcome in {BackgroundTaskTrigger.COMPLETE, BackgroundTaskTrigger.DISCONNECT}
    if callable(trigger):
        return bool(trigger(outcome))
    if trigger is BackgroundTaskTrigger.ALWAYS:
        return True
    if isinstance(trigger, BackgroundTaskTrigger):
        return outcome is trigger
    if isinstance(trigger, Collection):
        return outcome in trigger
    return False


def _coerce_outcome(outcome: BackgroundTaskTrigger | str) -> BackgroundTaskTrigger:
    if isinstance(outcome, BackgroundTaskTrigger):
        return outcome
    normalized = _normalize_trigger(outcome)
    if isinstance(normalized, BackgroundTaskTrigger):
        return normalized
    raise TypeError(f"Invalid background task outcome: {outcome!r}")


class BackgroundTask:
    def __init__(
        self,
        func: Callable[P, Any],
        *args: P.args,
        trigger: BackgroundTaskTriggerInput = None,
        run_on: BackgroundTaskTriggerInput = None,
        when: BackgroundTaskTriggerInput = None,
        **kwargs: P.kwargs,
    ) -> None:
        self.func = func
        self.args = args
        self.kwargs = kwargs
        self.is_async = is_async_callable(func)
        selected = [value for value in (trigger, run_on, when) if value is not None]
        if len(selected) > 1:
            raise TypeError("Use only one of 'trigger', 'run_on' or 'when'.")
        self.trigger = _normalize_trigger(selected[0] if selected else None)

    def matches(self, outcome: BackgroundTaskTrigger) -> bool:
        return _trigger_matches(self.trigger, outcome)

    async def __call__(self, outcome: BackgroundTaskTrigger | str | None = None) -> None:
        if outcome is None:
            selected_outcome = None
        else:
            selected_outcome = _coerce_outcome(outcome)
        if selected_outcome is not None and not self.matches(selected_outcome):
            return
        if self.is_async:
            await self.func(*self.args, **self.kwargs)
        else:
            await run_in_threadpool(self.func, *self.args, **self.kwargs)


class BackgroundTasks(BackgroundTask):
    def __init__(
        self,
        tasks: Sequence[BackgroundTask] | None = None,
        *,
        trigger: BackgroundTaskTriggerInput = None,
        run_on: BackgroundTaskTriggerInput = None,
        when: BackgroundTaskTriggerInput = None,
    ):
        self.tasks = list(tasks) if tasks else []
        selected = [value for value in (trigger, run_on, when) if value is not None]
        if len(selected) > 1:
            raise TypeError("Use only one of 'trigger', 'run_on' or 'when'.")
        self.trigger = _normalize_trigger(selected[0] if selected else None)

    def add_task(
        self,
        func: Callable[P, Any],
        *args: P.args,
        trigger: BackgroundTaskTriggerInput = None,
        run_on: BackgroundTaskTriggerInput = None,
        when: BackgroundTaskTriggerInput = None,
        **kwargs: P.kwargs,
    ) -> None:
        task = BackgroundTask(func, *args, trigger=trigger, run_on=run_on, when=when, **kwargs)
        self.tasks.append(task)

    async def __call__(self, outcome: BackgroundTaskTrigger | str | None = None) -> None:
        if outcome is None:
            selected_outcome = None
        else:
            selected_outcome = _coerce_outcome(outcome)
        if selected_outcome is not None and self.trigger is not None and not self.matches(selected_outcome):
            return
        for task in self.tasks:
            if selected_outcome is not None and self.trigger is not None and task.trigger is None:
                # A group-level trigger acts as the default for unconfigured tasks.
                await task()
            else:
                await task(selected_outcome)
