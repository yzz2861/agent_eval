import builtins
import gc
import os
import struct
import tracemalloc
from pathlib import Path

import pytest

import dbfread.dbf as dbf_module
from dbfread import DBF, MemoReadError, MissingMemoFile, UnknownFieldError

CASES = Path(__file__).resolve().parent / 'cases'


def write_projection_dbf(directory, count=25):
    fields = [
        (b'CODE', b'C', 8, 0),
        (b'NOTES', b'M', 10, 0),
    ]
    rows = [
        b' ' + str(index).encode('ascii').ljust(8) + b'         1'
        for index in range(count)
    ]
    record_length = 1 + sum(length for _, _, length, _ in fields)
    header_length = (len(fields) + 1) * 32 + 1
    header = bytearray(struct.pack(
        '<BBBBIHH', 0x83, 126, 9, 10, count, header_length,
        record_length) + bytes(20))
    header[29] = 0

    for name, kind, length, decimal in fields:
        header.extend(struct.pack(
            '<11scIBB14x', name, kind, 0, length % 256, decimal))

    path = directory / 'ledger.dbf'
    path.write_bytes(
        bytes(header) + b'\r' + b''.join(rows) + b'\x1a')
    return path


def track_memo_file_opens(monkeypatch):
    real_open = builtins.open
    opened_paths = []

    def tracking_open(file, mode='r', *args, **kwargs):
        path = os.fspath(file)
        if str(path).lower().endswith(('.fpt', '.dbt')):
            opened_paths.append(path)
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, 'open', tracking_open)

    find_calls = []
    open_memofile_calls = []
    real_find_memofile = dbf_module.find_memofile
    real_open_memofile = dbf_module.open_memofile

    def tracking_find_memofile(*args, **kwargs):
        find_calls.append(args)
        return real_find_memofile(*args, **kwargs)

    def tracking_open_memofile(*args, **kwargs):
        open_memofile_calls.append(args[0])
        return real_open_memofile(*args, **kwargs)

    monkeypatch.setattr(dbf_module, 'find_memofile',
                        tracking_find_memofile)
    monkeypatch.setattr(dbf_module, 'open_memofile',
                        tracking_open_memofile)
    return opened_paths, find_calls, open_memofile_calls


def test_ordinary_projection_returns_typed_ids_without_memo_sidecar(
        tmp_path, monkeypatch):
    path = write_projection_dbf(tmp_path, count=25)
    opened_paths, find_calls, open_calls = track_memo_file_opens(monkeypatch)

    table = DBF(str(path), fields=['CODE'])

    assert table.memofilename is None
    records = list(table)

    assert len(records) == 25
    assert [record['CODE'] for record in records] == [
        str(index) for index in range(25)]
    assert all(type(record['CODE']) is str for record in records)
    assert all(list(record) == ['CODE'] for record in records)
    assert opened_paths == []
    assert find_calls == []
    assert open_calls == []


def test_missing_memo_reports_each_value_without_affecting_code(
        tmp_path):
    path = write_projection_dbf(tmp_path, count=5)
    table = DBF(str(path), fields=['CODE', 'NOTES'])

    records = list(table)
    assert len(records) == 5

    for index, record in enumerate(records):
        assert record['CODE'] == str(index)

        error = record['NOTES']
        assert isinstance(error, MemoReadError)
        assert isinstance(error, MissingMemoFile)
        assert error.record_index == index
        assert error.record_number == index + 1
        assert error.field_name == 'NOTES'
        assert error.memo_index == 1
        assert error.reason == 'missing_memo_file'

        message = str(error)
        assert 'NOTES' in message
        assert 'record {} '.format(index + 1) in message
        assert 'memo index 1' in message


def test_strict_memo_policy_raises_record_level_error(tmp_path):
    path = write_projection_dbf(tmp_path, count=3)
    table = DBF(str(path), fields=['CODE', 'NOTES'],
                memo_errors='raise')

    with pytest.raises(MemoReadError) as exc_info:
        next(iter(table))

    error = exc_info.value
    assert isinstance(error, MissingMemoFile)
    assert error.record_index == 0
    assert error.record_number == 1
    assert error.field_name == 'NOTES'
    assert error.memo_index == 1


def test_projection_still_reads_available_memo_sidecar():
    path = CASES / 'memotest.dbf'
    table = DBF(str(path), fields=['NAME', 'MEMO'])

    records = list(table)
    assert [record['NAME'] for record in records] == ['Alice', 'Bob']
    assert [record['MEMO'] for record in records] == [
        'Alice memo', 'Bob memo']


def test_field_selection_case_factory_and_select():
    path = CASES / 'no_memofile.dbf'

    lowercase = DBF(str(path), fields=['name'], lowernames=True)
    record = next(iter(lowercase))
    assert list(record) == ['name']
    assert record['name'] == 'Alice'

    pairs = DBF(str(path), fields=['NAME'], recfactory=None)
    assert next(iter(pairs)) == [('NAME', 'Alice')]

    table = DBF(str(path), fields=['NAME', 'BIRTHDATE'])
    selected = table.select(['NAME'])
    assert list(selected) == [
        {'NAME': 'Alice'}, {'NAME': 'Bob'}]


def test_unknown_projected_field_raises_before_scan(tmp_path):
    path = write_projection_dbf(tmp_path)
    with pytest.raises(UnknownFieldError, match='CODE'):
        DBF(str(path), fields=['ID'])


def test_4500_row_id_scan_has_no_memo_open_and_bounded_heap(
        tmp_path, monkeypatch):
    count = 4500
    path = write_projection_dbf(tmp_path, count=count)
    opened_paths, find_calls, open_calls = track_memo_file_opens(monkeypatch)

    table = DBF(str(path), fields=['CODE'])
    assert table.memofilename is None

    gc.collect()
    tracemalloc.start(25)
    try:
        first = None
        last = None
        seen = 0
        for record in table:
            code = record['CODE']
            if seen == 0:
                first = code
            last = code
            seen += 1
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert seen == count
    assert first == '0'
    assert last == str(count - 1)
    assert opened_paths == []
    assert find_calls == []
    assert open_calls == []
    assert peak_bytes < 300 * 1024, peak_bytes


def test_existing_missing_memofile_fixture_identifies_distinct_values():
    path = CASES / 'no_memofile.dbf'
    records = list(DBF(str(path), fields=['NAME', 'MEMO']))

    assert [record['NAME'] for record in records] == ['Alice', 'Bob']
    errors = [record['MEMO'] for record in records]

    assert [error.record_index for error in errors] == [0, 1]
    assert [error.record_number for error in errors] == [1, 2]
    assert [error.memo_index for error in errors] == [1, 2]
    assert all(isinstance(error, MissingMemoFile) for error in errors)
    assert all(error.field_name == 'MEMO' for error in errors)
