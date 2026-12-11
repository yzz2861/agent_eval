import os
from pathlib import Path

import pytest

from lsm.wal import (
    _HEADER,
    _encode,
    WalCorruptionError,
    WriteAheadLog,
)


def test_append_and_replay_round_trip(tmp_path: Path):
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    wal.append(b"a", b"1")
    wal.append(b"b", b"2")
    wal.append(b"a", None)  # delete
    wal.close()

    replayed = list(WriteAheadLog.replay(path))
    assert replayed == [(b"a", b"1"), (b"b", b"2"), (b"a", None)]


def test_replay_missing_file_yields_nothing(tmp_path: Path):
    assert list(WriteAheadLog.replay(tmp_path / "does-not-exist.log")) == []


def test_replay_stops_cleanly_at_truncated_tail(tmp_path: Path):
    """Simulates a crash mid-write: the last record's bytes never fully hit disk."""
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    wal.append(b"a", b"1")
    wal.append(b"b", b"2")
    wal.close()

    good_bytes = path.read_bytes()
    wal2 = WriteAheadLog(path)
    wal2.append(b"c", b"3")
    wal2.close()
    full_bytes = path.read_bytes()

    # Truncate partway into the third record, as if the process died
    # mid-fwrite before the OS finished flushing it.
    partial_length = len(good_bytes) + (len(full_bytes) - len(good_bytes)) // 2
    path.write_bytes(full_bytes[:partial_length])

    replayed = list(WriteAheadLog.replay(path))
    assert replayed == [(b"a", b"1"), (b"b", b"2")]


def test_replay_stops_at_corrupted_checksum(tmp_path: Path):
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    wal.append(b"a", b"1")
    wal.close()

    data = bytearray(path.read_bytes())
    # Flip a bit inside the payload without changing the length prefix,
    # so the corruption is only detectable via the CRC32.
    data[-1] ^= 0xFF
    path.write_bytes(bytes(data))

    assert list(WriteAheadLog.replay(path)) == []


def test_large_values_round_trip(tmp_path: Path):
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    big_value = b"x" * 100_000
    wal.append(b"big", big_value)
    wal.close()

    assert list(WriteAheadLog.replay(path)) == [(b"big", big_value)]


def test_recover_truncates_torn_tail_before_future_appends(tmp_path: Path):
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    wal.append(b"a", b"1")
    wal.append(b"b", b"2")
    wal.close()
    good_size = path.stat().st_size

    torn_record = _encode(b"c", b"partial-value")
    with open(path, "ab") as handle:
        handle.write(torn_record[: len(torn_record) // 2])
        handle.flush()
        os.fsync(handle.fileno())

    seen: list[tuple[bytes, bytes | None]] = []
    info = WriteAheadLog.recover(
        path, apply=lambda key, value: seen.append((key, value))
    )

    assert info.repaired is True
    assert info.valid_bytes == good_size
    assert info.recovered_records == 2
    assert seen == [(b"a", b"1"), (b"b", b"2")]
    assert path.stat().st_size == good_size

    wal = WriteAheadLog(path)
    wal.append(b"c", b"3")
    wal.close()

    assert list(WriteAheadLog.replay(path)) == [
        (b"a", b"1"),
        (b"b", b"2"),
        (b"c", b"3"),
    ]
    assert WriteAheadLog.recover(path).repaired is False


def test_recover_rejects_complete_middle_corruption_and_preserves_file(
    tmp_path: Path,
):
    path = tmp_path / "wal.log"
    first_record = _encode(b"before", b"1")
    wal = WriteAheadLog(path)
    wal.append(b"before", b"1")
    wal.append(b"bad", b"bad-value")
    wal.append(b"after", b"2")
    wal.close()

    data = bytearray(path.read_bytes())
    corrupt_offset = len(first_record) + _HEADER.size + 12
    data[corrupt_offset] ^= 0xFF
    path.write_bytes(bytes(data))
    preserved_bytes = path.read_bytes()

    with pytest.raises(WalCorruptionError, match="CRC32"):
        WriteAheadLog.recover(path)

    assert path.read_bytes() == preserved_bytes
