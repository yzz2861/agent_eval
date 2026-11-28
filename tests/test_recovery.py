from __future__ import annotations

import io
import typing

from dissect.eventlog.evt import Evt
from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.evtx import Evtx

if typing.TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _evt_bytes(path: Path) -> bytearray:
    return bytearray(path.read_bytes())


def _empty_evt(path: Path) -> bytearray:
    data = _evt_bytes(path)
    data[16:20] = (48).to_bytes(4, "little")
    data[20:24] = (48).to_bytes(4, "little")

    eof = c_evt.EVENTLOGEOF(
        RecordSizeBeginning=40,
        One=0x11111111,
        Two=0x22222222,
        Three=0x33333333,
        Four=0x44444444,
        BeginRecord=48,
        EndRecord=48,
        CurrentRecordNumber=1,
        OldestRecordNumber=1,
        RecordSizeEnd=40,
    )
    data[48:88] = eof.dumps()
    data[88:] = b"\x00" * (len(data) - 88)
    return data


def _empty_evtx(path: Path) -> bytearray:
    data = bytearray(path.read_bytes())
    chunk = 0x1000
    data[chunk + 0x2C : chunk + 0x30] = (512).to_bytes(4, "little")
    data[chunk + 0x30 : chunk + 0x34] = (512).to_bytes(4, "little")
    data[chunk + 512 :] = b"\x00" * (len(data) - chunk - 512)
    return data


def test_evt_clean_and_recovered_boundaries(get_absolute_path: Callable[[str], Path]) -> None:
    data = _evt_bytes(get_absolute_path("_data/TestLog.evt"))

    with io.BytesIO(data) as fh:
        evt = Evt(fh)
        assert len(list(evt)) == 5

    assert evt.recovery.clean
    assert evt.recovery.unknown_range is None
    assert evt.recovery.last_trusted_boundary == 944

    # Remove the header of the third record, leaving the rest of the log intact.
    data[372:428] = b"\x00" * 56

    with io.BytesIO(data) as fh:
        evt = Evt(fh)
        records = list(evt)

    assert [record.RecordNumber for record in records] == [1, 2, 4, 5]
    assert evt.recovery.last_trusted_boundary == 372
    assert evt.recovery.first_recovery_position == 532
    assert evt.recovery.unknown_range == (372, 532)
    assert evt.recovery.status == "recovered"


def test_evt_empty_is_not_unenumerable(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")
    empty = _empty_evt(path)

    with io.BytesIO(empty) as fh:
        evt = Evt(fh)
        assert list(evt) == []

    assert evt.recovery.empty
    assert not evt.recovery.unenumerable
    assert evt.recovery.unknown_range is None

    # The same header, but the record area (including the EOF marker) is gone.
    damaged = _evt_bytes(path)
    damaged[48:944] = b"\x00" * (944 - 48)

    with io.BytesIO(damaged) as fh:
        evt = Evt(fh)
        assert list(evt) == []

    assert not evt.recovery.empty
    assert evt.recovery.unenumerable
    assert evt.recovery.unknown_range is not None


def test_evt_tail_record_reports_missing_records_without_recovery(
    get_absolute_path: Callable[[str], Path],
) -> None:
    data = _evt_bytes(get_absolute_path("_data/TestLog.evt"))
    data[736:792] = b"\x00" * 56

    with io.BytesIO(data) as fh:
        evt = Evt(fh)
        records = list(evt)

    assert [record.RecordNumber for record in records] == [1, 2, 3, 4]
    assert evt.recovery.last_trusted_boundary == 736
    assert evt.recovery.first_recovery_position is None
    assert evt.recovery.unknown_range == (736, 944)
    assert evt.recovery.unenumerable


def test_evtx_clean_and_recovered_boundaries(get_absolute_path: Callable[[str], Path]) -> None:
    data = bytearray(get_absolute_path("_data/TestLogX.evtx").read_bytes())

    with io.BytesIO(data) as fh:
        evtx = Evtx(fh)
        assert len(list(evtx)) == 5

    assert evtx.recovery.clean
    assert evtx.recovery.unknown_range is None
    assert evtx.recovery.last_trusted_boundary == 0x1000 + 0xCB0

    # Remove the signature of the third record in the (only) chunk.
    data[0x1000 + 2384 : 0x1000 + 2388] = b"\x00" * 4

    with io.BytesIO(data) as fh:
        evtx = Evtx(fh)
        records = list(evtx)

    assert [record["EventID"] for record in records] == [1, 2, 65534, 5]
    assert evtx.recovery.last_trusted_boundary == 0x1000 + 2384
    assert evtx.recovery.first_recovery_position == 0x1000 + 2640
    assert evtx.recovery.unknown_range == (0x1000 + 2384, 0x1000 + 2640)
    assert evtx.recovery.status == "recovered"


def test_evtx_empty_chunk_is_not_unenumerable(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLogX.evtx")
    empty = _empty_evtx(path)

    with io.BytesIO(empty) as fh:
        evtx = Evtx(fh)
        assert list(evtx) == []

    assert evtx.recovery.empty
    assert not evtx.recovery.unenumerable
    assert evtx.recovery.unknown_range is None
    assert evtx.recovery.segments[0].empty

    # The chunk header claims there are records, but the record area is empty.
    damaged = bytearray(path.read_bytes())
    damaged[0x1000 + 512 :] = b"\x00" * (len(damaged) - 0x1000 - 512)

    with io.BytesIO(damaged) as fh:
        evtx = Evtx(fh)
        assert list(evtx) == []

    assert not evtx.recovery.empty
    assert evtx.recovery.unenumerable
    assert evtx.recovery.segments[0].unenumerable
    assert evtx.recovery.unknown_range is not None
