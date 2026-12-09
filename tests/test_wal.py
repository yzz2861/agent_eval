from io import BytesIO
from struct import pack

import pytest

from soonerdb.io import TruncatedRecordError, read_pairs, write_pair
from soonerdb.memtable import MemTable
from soonerdb.wal import WAL, WALRecovery


def encode_pair(key, value):
    buffer = BytesIO()
    write_pair(buffer.write, key, value)
    return buffer.getvalue()


def close_wal(wal):
    wal.wal.flush()
    wal.wal.close()


def test_restore_truncates_half_written_length(tmp_path):
    complete_records = [("a", "value"), ("b", "other")]
    valid_data = b"".join(encode_pair(key, value) for key, value in complete_records)
    wal_path = tmp_path / "wal.dat"
    wal_path.write_bytes(valid_data + b"\x01\x00")

    wal = WAL(wal_path)
    memtable = MemTable()
    recovery = wal.restore(memtable)

    assert isinstance(recovery, WALRecovery)
    assert recovery.records == complete_records
    assert recovery.valid_length == len(valid_data)
    assert recovery.truncated is True
    assert recovery.first_truncated_position == len(valid_data)
    assert recovery.first_underwrite_position == len(valid_data)
    assert recovery.first_missing_byte_position == len(valid_data) + 2
    assert recovery.first_missing_position == len(valid_data) + 2
    assert list(memtable.items()) == complete_records
    assert wal_path.read_bytes() == valid_data
    close_wal(wal)


def test_restore_does_not_publish_partial_record_body(tmp_path):
    complete_records = [("a", "value")]
    valid_data = b"".join(encode_pair(key, value) for key, value in complete_records)
    partial_record = pack("I", 5) + b"ab"
    wal_path = tmp_path / "wal.dat"
    wal_path.write_bytes(valid_data + partial_record)

    wal = WAL(wal_path)
    recovery = wal.restore(MemTable())

    assert recovery.records == complete_records
    assert recovery.first_truncated_position == len(valid_data)
    assert recovery.first_missing_byte_position == len(valid_data) + 6
    assert wal_path.read_bytes() == valid_data

    wal.set("new", "commit")
    close_wal(wal)

    reopened = WAL(wal_path)
    reopened_recovery = reopened.restore(MemTable())
    assert reopened_recovery.records == complete_records + [("new", "commit")]
    assert reopened_recovery.truncated is False
    assert reopened_recovery.records.count(("a", "value")) == 1
    close_wal(reopened)


def test_read_pairs_reports_short_read_instead_of_struct_error():
    with pytest.raises(TruncatedRecordError) as error:
        list(read_pairs(BytesIO(b"\x01").read))

    assert error.value.record_position == 0
    assert error.value.missing_position == 1


def test_recovery_reads_prefix_once_and_appends_without_readback(tmp_path):
    complete_records = [(f"{index:03}", f"{index:03}") for index in range(420)]
    valid_data = b"".join(encode_pair(key, value) for key, value in complete_records)
    partial_record = pack("I", 5) + b"ab"
    wal_path = tmp_path / "wal.dat"
    wal_path.write_bytes(valid_data + partial_record)

    wal = WAL(wal_path)
    original_read = wal.wal.read
    bytes_read = 0

    def counting_read(size=-1):
        nonlocal bytes_read
        data = original_read(size)
        bytes_read += len(data)
        return data

    wal.wal.read = counting_read
    recovery = wal.recover()
    first_recovery_reads = bytes_read

    assert recovery.records == complete_records
    assert first_recovery_reads < len(valid_data) * 1.15

    wal.set("extra", "x")
    assert bytes_read == first_recovery_reads
    close_wal(wal)
