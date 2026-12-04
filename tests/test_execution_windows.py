from __future__ import annotations

from datetime import UTC, datetime, time

import pytest

from apscheduler import ExecutionWindow


def test_cross_midnight_window_contains() -> None:
    window = ExecutionWindow(time(23), time(1))

    assert not window.contains(datetime(2020, 1, 1, 22, tzinfo=UTC))
    assert window.contains(datetime(2020, 1, 1, 23, tzinfo=UTC))
    assert window.contains(datetime(2020, 1, 2, 0, tzinfo=UTC))
    assert not window.contains(datetime(2020, 1, 2, 1, tzinfo=UTC))


def test_cross_midnight_window_next_start() -> None:
    window = ExecutionWindow(time(23), time(1))

    assert window.next_start(datetime(2020, 1, 1, 22, tzinfo=UTC)) == datetime(
        2020, 1, 1, 23, tzinfo=UTC
    )
    assert window.next_start(datetime(2020, 1, 2, 1, tzinfo=UTC)) == datetime(
        2020, 1, 2, 23, tzinfo=UTC
    )


def test_same_day_window_next_start() -> None:
    window = ExecutionWindow(time(2), time(4))

    assert window.next_start(datetime(2020, 1, 1, 1, tzinfo=UTC)) == datetime(
        2020, 1, 1, 2, tzinfo=UTC
    )
    assert window.next_start(datetime(2020, 1, 1, 3, tzinfo=UTC)) == datetime(
        2020, 1, 2, 2, tzinfo=UTC
    )


def test_same_window_start_and_end_is_invalid() -> None:
    with pytest.raises(ValueError, match="start and end must differ"):
        ExecutionWindow(time(1), time(1))


def test_aware_window_time_is_invalid() -> None:
    with pytest.raises(ValueError, match="must be naive"):
        ExecutionWindow(time(1, tzinfo=UTC), time(2))
