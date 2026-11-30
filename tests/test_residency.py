from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest

from dissect.etl.residency import (
    CROSS_PROCESSOR_DESCRIPTION,
    CSWITCH_OPCODE,
    KERNEL_THREAD_PROVIDER_ID,
    MISSING_NEXT_SWITCH_DESCRIPTION,
    REUSE_DESCRIPTION,
    CrossProcessorConflict,
    MissingNextSwitch,
    SwitchEvent,
    ThreadIdReuse,
    ThreadResidency,
    cswitch_events,
    thread_residencies,
)


def switch(timestamp: int, processor: int, old_thread_id: int, new_thread_id: int) -> SwitchEvent:
    return SwitchEvent(timestamp, processor, old_thread_id, new_thread_id)


def test_thread_residencies_uses_two_switch_events_as_evidence() -> None:
    report = thread_residencies(
        [
            switch(10, 0, 0, 100),
            switch(20, 0, 100, 200),
            switch(30, 0, 200, 100),
            switch(40, 0, 100, 0),
        ]
    )

    assert report.residencies == (
        ThreadResidency(100, 0, 10, 20),
        ThreadResidency(200, 0, 20, 30),
        ThreadResidency(100, 0, 30, 40),
    )
    assert report.missing_next_switches == ()
    assert report.thread_id_reuses == (
        ThreadIdReuse(
            thread_id=100,
            first_seen=10,
            timestamp=30,
            processor=0,
            description=REUSE_DESCRIPTION,
        ),
    )
    assert report.cross_processor_conflicts == ()


def test_thread_residencies_cuts_uncertified_tail() -> None:
    report = thread_residencies(
        [
            switch(10, 0, 0, 100),
            switch(20, 0, 100, 200),
            switch(30, 0, 200, 300),
        ],
        window_end=50,
    )

    assert report.residencies == (
        ThreadResidency(100, 0, 10, 20),
        ThreadResidency(200, 0, 20, 30),
    )
    assert report.missing_next_switches == (
        MissingNextSwitch(
            thread_id=300,
            processor=0,
            start=30,
            window_end=50,
            description=MISSING_NEXT_SWITCH_DESCRIPTION,
        ),
    )
    assert report.missing_next_switches[0].uncertified_duration == 20


def test_thread_residencies_does_not_report_idle_tail() -> None:
    report = thread_residencies(
        [
            switch(10, 0, 0, 100),
            switch(20, 0, 100, 0),
        ],
        window_end=50,
    )

    assert report.residencies == (ThreadResidency(100, 0, 10, 20),)
    assert report.missing_next_switches == ()


def test_thread_residencies_tracks_processors_independently() -> None:
    report = thread_residencies(
        [
            switch(10, 0, 0, 100),
            switch(11, 1, 0, 100),
            switch(20, 0, 100, 200),
            switch(21, 1, 100, 200),
        ]
    )

    assert report.residencies == (
        ThreadResidency(100, 0, 10, 20),
        ThreadResidency(100, 1, 11, 21),
    )
    assert report.cross_processor_conflicts == (
        CrossProcessorConflict(
            thread_id=100,
            timestamp=11,
            processors=(0, 1),
            description=CROSS_PROCESSOR_DESCRIPTION,
        ),
        CrossProcessorConflict(
            thread_id=200,
            timestamp=21,
            processors=(0, 1),
            description=CROSS_PROCESSOR_DESCRIPTION,
        ),
    )


def test_thread_residencies_reports_each_overlapping_interval_once() -> None:
    report = thread_residencies(
        [
            switch(10, 0, 0, 100),
            switch(11, 1, 0, 100),
            switch(12, 2, 0, 100),
        ]
    )

    assert report.cross_processor_conflicts == (
        CrossProcessorConflict(
            thread_id=100,
            timestamp=11,
            processors=(0, 1),
            description=CROSS_PROCESSOR_DESCRIPTION,
        ),
        CrossProcessorConflict(
            thread_id=100,
            timestamp=12,
            processors=(0, 1, 2),
            description=CROSS_PROCESSOR_DESCRIPTION,
        ),
    )


def test_thread_residencies_clips_events_to_window() -> None:
    report = thread_residencies(
        [
            switch(5, 0, 0, 99),
            switch(10, 0, 99, 100),
            switch(20, 0, 100, 200),
            switch(30, 0, 200, 300),
        ],
        window_start=10,
        window_end=25,
    )

    assert report.residencies == (ThreadResidency(100, 0, 10, 20),)
    assert report.missing_next_switches == (
        MissingNextSwitch(
            thread_id=200,
            processor=0,
            start=20,
            window_end=25,
            description=MISSING_NEXT_SWITCH_DESCRIPTION,
        ),
    )


def test_thread_residencies_uses_pre_window_state_for_clipped_interval() -> None:
    report = thread_residencies(
        [
            switch(5, 0, 0, 100),
            switch(20, 0, 100, 200),
            switch(30, 0, 200, 300),
        ],
        window_start=10,
        window_end=25,
    )

    assert report.residencies == (ThreadResidency(100, 0, 10, 20),)


def test_thread_residencies_accepts_event_like_objects() -> None:
    report = thread_residencies(
        [
            SimpleNamespace(timestamp=10, cpu=0, OldThreadId=0, NewThreadId=100),
            SimpleNamespace(timestamp=20, cpu=0, OldThreadId=100, NewThreadId=200),
        ]
    )

    assert report.residencies == (ThreadResidency(100, 0, 10, 20),)


def test_thread_residencies_rejects_invalid_window() -> None:
    with pytest.raises(ValueError, match="window_end"):
        thread_residencies([], window_start=20, window_end=10)


def test_cswitch_events_reads_processor_from_buffer() -> None:
    record = MagicMock()
    record.header.timestamp = 10
    record.event.provider_id.return_value = KERNEL_THREAD_PROVIDER_ID
    record.event.opcode = CSWITCH_OPCODE
    record.event.OldThreadId = 100
    record.event.NewThreadId = 200

    other_record = MagicMock()
    other_record.event.provider_id.return_value = UUID(int=1)
    other_record.event.opcode = CSWITCH_OPCODE

    buffer = MagicMock()
    buffer.header.ProcessorIndex = 3
    buffer.__iter__.return_value = iter([record, other_record])
    etl = MagicMock()
    etl.buffers.return_value = iter([buffer])

    assert list(cswitch_events(etl)) == [SwitchEvent(10, 3, 100, 200)]


def test_cswitch_events_accepts_callable_opcode() -> None:
    record = MagicMock()
    record.header.timestamp = 10
    record.event.provider_id.return_value = KERNEL_THREAD_PROVIDER_ID
    record.event.opcode.return_value = CSWITCH_OPCODE
    record.event.OldThreadId = 100
    record.event.NewThreadId = 200

    buffer = MagicMock()
    buffer.header.ProcessorIndex = 1
    buffer.__iter__.return_value = iter([record])
    etl = MagicMock()
    etl.buffers.return_value = iter([buffer])

    assert list(cswitch_events(etl)) == [SwitchEvent(10, 1, 100, 200)]
