from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from uuid import UUID

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from datetime import datetime, timedelta

    from dissect.etl.etl import ETL


KERNEL_THREAD_PROVIDER_ID = UUID("{3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c}")
CSWITCH_OPCODE = 36
IDLE_THREAD_IDS = frozenset((0, 0xFFFFFFFF))
REUSE_DESCRIPTION = "Thread id was observed again; the switch events alone cannot prove this is the same thread."
CROSS_PROCESSOR_DESCRIPTION = (
    "The same thread id is active on multiple processors; this cannot be one simultaneous residency."
)
MISSING_NEXT_SWITCH_DESCRIPTION = "No later switch closes this residency, so its tail cannot be certified."


@dataclass(frozen=True, slots=True)
class SwitchEvent:
    timestamp: int | datetime
    processor: int
    old_thread_id: int
    new_thread_id: int

    def __post_init__(self) -> None:
        if isinstance(self.timestamp, int) and self.timestamp < 0:
            raise ValueError("switch event timestamp must be non-negative")
        if self.processor < 0:
            raise ValueError("switch event processor must be non-negative")
        if self.old_thread_id < 0:
            raise ValueError("switch event old thread id must be non-negative")
        if self.new_thread_id < 0:
            raise ValueError("switch event new thread id must be non-negative")


@dataclass(frozen=True, slots=True)
class ThreadResidency:
    thread_id: int
    processor: int
    start: int | datetime
    end: int | datetime

    @property
    def duration(self) -> int | timedelta:
        return self.end - self.start


@dataclass(frozen=True, slots=True)
class ThreadIdReuse:
    thread_id: int
    first_seen: int | datetime
    timestamp: int | datetime
    processor: int
    description: str


@dataclass(frozen=True, slots=True)
class CrossProcessorConflict:
    thread_id: int
    timestamp: int | datetime
    processors: tuple[int, ...]
    description: str


@dataclass(frozen=True, slots=True)
class MissingNextSwitch:
    thread_id: int
    processor: int
    start: int | datetime
    window_end: int | datetime | None
    description: str

    @property
    def uncertified_duration(self) -> int | timedelta | None:
        if self.window_end is None:
            return None
        return self.window_end - self.start


@dataclass(frozen=True, slots=True)
class ThreadResidencyReport:
    residencies: tuple[ThreadResidency, ...]
    missing_next_switches: tuple[MissingNextSwitch, ...]
    thread_id_reuses: tuple[ThreadIdReuse, ...]
    cross_processor_conflicts: tuple[CrossProcessorConflict, ...]


def thread_residencies(
    switch_events: Iterable[SwitchEvent | Any],
    window_start: int | datetime | None = None,
    window_end: int | datetime | None = None,
) -> ThreadResidencyReport:
    if isinstance(window_start, int) and window_start < 0:
        raise ValueError("window_start must be non-negative")
    if isinstance(window_end, int) and window_end < 0:
        raise ValueError("window_end must be non-negative")
    if window_start is not None and window_end is not None and window_end < window_start:
        raise ValueError("window_end must be greater than or equal to window_start")

    events = sorted(
        (_coerce_switch_event(event) for event in switch_events),
        key=lambda event: (event.timestamp, event.processor),
    )

    active_by_processor: dict[int, tuple[int, int | datetime]] = {}
    seen_threads: dict[int, tuple[int, int | datetime]] = {}
    active_thread_processors: dict[int, set[int]] = {}
    residencies: list[ThreadResidency] = []
    missing_next_switches: list[MissingNextSwitch] = []
    thread_id_reuses: list[ThreadIdReuse] = []
    cross_processor_conflicts: list[CrossProcessorConflict] = []

    def in_window(timestamp: int | datetime) -> bool:
        if window_start is not None and timestamp < window_start:
            return False
        return window_end is None or timestamp <= window_end

    def close_residency(processor: int, timestamp: int | datetime) -> None:
        active = active_by_processor.pop(processor, None)
        if active is None:
            return

        thread_id, start = active
        active_thread_processors.get(thread_id, set()).discard(processor)
        if window_start is None or timestamp >= window_start:
            interval_start = start if window_start is None or start >= window_start else window_start
            if interval_start < timestamp and in_window(interval_start) and in_window(timestamp):
                residencies.append(ThreadResidency(thread_id, processor, interval_start, timestamp))

    for switch_event in events:
        timestamp = switch_event.timestamp
        processor = switch_event.processor
        new_thread_id = switch_event.new_thread_id

        if window_end is not None and timestamp > window_end:
            continue

        close_residency(processor, timestamp)

        previous = seen_threads.get(new_thread_id)
        if previous is not None and previous != (processor, timestamp):
            thread_id_reuses.append(
                ThreadIdReuse(
                    thread_id=new_thread_id,
                    first_seen=previous[1],
                    timestamp=timestamp,
                    processor=processor,
                    description=REUSE_DESCRIPTION,
                )
            )
        else:
            seen_threads.setdefault(new_thread_id, (processor, timestamp))

        conflicting_processors = tuple(sorted(active_thread_processors.get(new_thread_id, set())))
        if conflicting_processors:
            conflict_processors = (*conflicting_processors, processor)
            cross_processor_conflicts.append(
                CrossProcessorConflict(
                    thread_id=new_thread_id,
                    timestamp=timestamp,
                    processors=conflict_processors,
                    description=CROSS_PROCESSOR_DESCRIPTION,
                )
            )

        if new_thread_id not in IDLE_THREAD_IDS:
            active_by_processor[processor] = (new_thread_id, timestamp)
            active_thread_processors.setdefault(new_thread_id, set()).add(processor)

    for processor, (thread_id, start) in sorted(active_by_processor.items()):
        interval_start = max(start, window_start) if window_start is not None else start
        if window_end is None or interval_start <= window_end:
            missing_next_switches.append(
                MissingNextSwitch(
                    thread_id=thread_id,
                    processor=processor,
                    start=interval_start,
                    window_end=window_end,
                    description=MISSING_NEXT_SWITCH_DESCRIPTION,
                )
            )

    return ThreadResidencyReport(
        residencies=tuple(residencies),
        missing_next_switches=tuple(missing_next_switches),
        thread_id_reuses=tuple(thread_id_reuses),
        cross_processor_conflicts=tuple(cross_processor_conflicts),
    )


def cswitch_events(etl: ETL) -> Iterator[SwitchEvent]:
    for buffer in etl.buffers():
        processor = buffer.header.ProcessorIndex
        for record in buffer:
            event = record.event
            opcode = getattr(event, "opcode", None)
            if callable(opcode):
                opcode = opcode()
            if event.provider_id() != KERNEL_THREAD_PROVIDER_ID or opcode != CSWITCH_OPCODE:
                continue

            yield SwitchEvent(
                timestamp=record.header.timestamp,
                processor=processor,
                old_thread_id=event.OldThreadId,
                new_thread_id=event.NewThreadId,
            )


def _event_value(event: SwitchEvent | Any, name: str) -> Any:
    if isinstance(event, SwitchEvent):
        return getattr(event, name)

    aliases = {
        "timestamp": ("timestamp", "ts", "time"),
        "processor": ("processor", "processor_index", "cpu"),
        "old_thread_id": ("old_thread_id", "OldThreadId"),
        "new_thread_id": ("new_thread_id", "NewThreadId"),
    }
    for alias in aliases[name]:
        if hasattr(event, alias):
            value = getattr(event, alias)
            return value() if callable(value) else value

    if isinstance(event, dict):
        for alias in aliases[name]:
            if alias in event:
                return event[alias]

    raise AttributeError(f"switch event does not provide {name}")


def _coerce_switch_event(event: SwitchEvent | Any) -> SwitchEvent:
    if isinstance(event, SwitchEvent):
        return event

    return SwitchEvent(
        timestamp=_event_value(event, "timestamp"),
        processor=_event_value(event, "processor"),
        old_thread_id=_event_value(event, "old_thread_id"),
        new_thread_id=_event_value(event, "new_thread_id"),
    )
