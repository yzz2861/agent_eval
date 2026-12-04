# This file is a part of Dramatiq.
#
# Copyright (C) 2026 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, Optional, Protocol, Union

from .common import current_millis

#: A deadline is always represented as an absolute UNIX timestamp in
#: milliseconds, matching ``Message.message_timestamp`` and the broker
#: delay queue ``eta`` option.
Deadline = Optional[int]

#: Values accepted when configuring a deadline: absolute epoch
#: milliseconds, a datetime, a relative timedelta, or ``None``.
DeadlineInput = Union[int, float, datetime, timedelta, None]

#: Values accepted for relative deadline budgets, in milliseconds or
#: as a timedelta.
DeadlineTimeoutInput = Union[int, float, timedelta, None]


class Clock(Protocol):
    """A source of the current time used by deadline checks.

    Implementations only need to return the current UNIX time in
    milliseconds from :meth:`now_millis`.  Tests can supply a fake
    clock to :class:`~dramatiq.middleware.Deadlines` or install one
    globally with :func:`set_clock`.
    """

    def now_millis(self) -> int:
        """Return the current UNIX time in milliseconds."""
        ...


class SystemClock:
    """The default clock, backed by :func:`time.time`."""

    def now_millis(self) -> int:
        return current_millis()


class FakeClock:
    """A deterministic clock for tests.

    The clock starts at ``start`` milliseconds (default ``0``) and only
    moves forward when :meth:`advance` is called.  Worker threads that
    cooperate with the clock (for example by waiting on a
    ``threading.Event`` that the test releases after advancing the
    clock) can then observe deadline expiry without real delays.
    """

    def __init__(self, start: int = 0) -> None:
        self._now = int(start)

    def now_millis(self) -> int:
        return self._now

    def advance(self, milliseconds: Union[int, float]) -> int:
        """Move the clock forward by ``milliseconds`` and return the
        new reading.
        """
        self._now += int(milliseconds)
        return self._now

    def set(self, milliseconds: Union[int, float]) -> int:
        """Set the clock to an absolute reading in milliseconds."""
        self._now = int(milliseconds)
        return self._now


_system_clock = SystemClock()
_default_clock: Optional[Clock] = None


def get_clock() -> Clock:
    """Return the currently configured deadline clock."""
    return _default_clock or _system_clock


def set_clock(clock: Optional[Clock]) -> Optional[Clock]:
    """Install a process-wide deadline clock and return the previous
    one.  Pass ``None`` to restore the system clock.

    Prefer :func:`use_clock` in tests so the clock is reset
    automatically.
    """
    global _default_clock
    previous = _default_clock
    _default_clock = clock
    return previous


@contextmanager
def use_clock(clock: Clock) -> Iterator[Clock]:
    """Temporarily install ``clock`` as the process-wide deadline
    clock, restoring the previous clock on exit.
    """
    previous = set_clock(clock)
    try:
        yield clock
    finally:
        set_clock(previous)


def clock_now_millis(clock: Optional[Any] = None) -> int:
    """Read the current time in milliseconds from ``clock``.

    This accepts objects implementing :meth:`now_millis`,
    :meth:`now_ms`, :meth:`current_millis` or a callable ``now`` /
    ``time`` attribute, so custom test clocks do not have to subclass
    :class:`FakeClock`.
    """
    if clock is None:
        return get_clock().now_millis()

    for attribute in ("now_millis", "now_ms", "current_millis"):
        method = getattr(clock, attribute, None)
        if callable(method):
            return int(method())

    for attribute in ("now", "time"):
        method = getattr(clock, attribute, None)
        if callable(method):
            value = method()
            if isinstance(value, (int, float)):
                # Heuristic: epoch seconds are ~1.7e9 while epoch
                # milliseconds are ~1.7e12.
                return int(value * 1000) if value < 10**11 else int(value)

    return current_millis()


def duration_to_millis(value: DeadlineTimeoutInput) -> Optional[int]:
    """Convert a relative duration (milliseconds as an int/float or a
    :class:`~datetime.timedelta`) to milliseconds.
    """
    if value is None:
        return None
    if isinstance(value, timedelta):
        return int(value.total_seconds() * 1000)
    if isinstance(value, (int, float)):
        return int(value)
    raise TypeError("deadline timeout must be an int, float or timedelta, got %r" % type(value))


def normalize_deadline(value: DeadlineInput, *, now_millis: Optional[int] = None) -> Deadline:
    """Normalize a deadline configuration value to absolute epoch
    milliseconds.

    * ``None`` returns ``None``.
    * ``int``/``float`` are treated as absolute UNIX milliseconds.
    * :class:`~datetime.datetime` values are converted to epoch
      milliseconds (naive datetimes are assumed to be UTC).
    * :class:`~datetime.timedelta` values are interpreted as a
      relative budget from ``now_millis``.
    """
    if value is None:
        return None

    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return int(value.timestamp() * 1000)

    if isinstance(value, timedelta):
        if now_millis is None:
            now_millis = clock_now_millis()
        return now_millis + duration_to_millis(value)

    if isinstance(value, (int, float)):
        return int(value)

    raise TypeError("deadline must be an int, float, datetime, timedelta or None, got %r" % type(value))


def resolve_deadline(
    *,
    deadline: DeadlineInput = None,
    deadline_timeout: DeadlineTimeoutInput = None,
    clock: Optional[Clock] = None,
) -> Deadline:
    """Resolve the two deadline configuration styles into a single
    absolute deadline in milliseconds.

    When both an absolute ``deadline`` and a relative
    ``deadline_timeout`` are given, the tighter (earlier) one wins.
    """
    now = clock_now_millis(clock)
    absolute = normalize_deadline(deadline, now_millis=now)
    timeout_ms = duration_to_millis(deadline_timeout)
    if timeout_ms is not None:
        relative = now + timeout_ms
        absolute = tighten_deadline(absolute, relative)
    return absolute


def tighten_deadline(*deadlines: Deadline) -> Deadline:
    """Return the earliest of the given absolute deadlines, ignoring
    ``None`` values.  Returns ``None`` when no deadline was provided.
    """
    candidates = [deadline for deadline in deadlines if deadline is not None]
    if not candidates:
        return None
    return min(candidates)


def deadline_remaining_ms(deadline: Deadline, *, now_millis: Optional[int] = None) -> Optional[int]:
    """Return the number of milliseconds until ``deadline`` (negative
    once it has passed), or ``None`` when there is no deadline.
    """
    if deadline is None:
        return None
    if now_millis is None:
        now_millis = clock_now_millis()
    return deadline - now_millis


def is_deadline_exceeded(deadline: Deadline, *, now_millis: Optional[int] = None) -> bool:
    """Return ``True`` when ``deadline`` is set and the clock has
    reached or passed it.
    """
    remaining = deadline_remaining_ms(deadline, now_millis=now_millis)
    return remaining is not None and remaining <= 0


#: Option names that carry deadline configuration on messages and
#: actors.  ``deadline`` is the canonical absolute value propagated
#: through retries and pipelines; the other names are resolved once
#: into ``deadline`` when a message is constructed.
DEADLINE_OPTION = "deadline"
DEADLINE_TIMEOUT_OPTIONS = ("deadline_timeout", "deadline_ttl")
DEADLINE_AT_OPTIONS = ("deadline_at", "deadline_ms")
DEADLINE_EXPIRED_MARKER = "deadline_expired"
DEADLINE_CALLBACK_OPTION = "on_deadline_exceeded"


def normalize_deadline_options(options: dict[str, Any], *, clock: Optional[Clock] = None) -> dict[str, Any]:
    """Normalize deadline-related keys in a message ``options`` dict
    in place and return it.

    Relative budgets and aliases are resolved into the canonical
    absolute ``deadline`` key so that the value stays stable across
    retries and pipeline propagation.
    """
    if not isinstance(options, dict):
        return options

    now = clock_now_millis(clock)

    absolute = options.get(DEADLINE_OPTION)
    if DEADLINE_OPTION not in options:
        for alias in DEADLINE_AT_OPTIONS:
            if alias in options:
                absolute = options[alias]
                break

    resolved = normalize_deadline(absolute, now_millis=now)

    for timeout_key in DEADLINE_TIMEOUT_OPTIONS:
        if timeout_key in options:
            timeout_ms = duration_to_millis(options[timeout_key])
            if timeout_ms is not None:
                resolved = tighten_deadline(resolved, now + timeout_ms)
            del options[timeout_key]

    for alias in DEADLINE_AT_OPTIONS:
        options.pop(alias, None)

    if resolved is not None:
        options[DEADLINE_OPTION] = resolved
    else:
        options.pop(DEADLINE_OPTION, None)

    return options


def merge_propagated_deadline(source_options: dict[str, Any], target_options: dict[str, Any]) -> Deadline:
    """Merge a deadline propagated from an upstream message with the
    deadline configured on the next message in a composition.

    The upstream absolute deadline is carried forward, and a deadline
    explicitly configured on the downstream message may tighten it
    (the earlier deadline wins).
    """
    source = source_options.get(DEADLINE_OPTION)
    target = target_options.get(DEADLINE_OPTION)
    return tighten_deadline(source, target)
