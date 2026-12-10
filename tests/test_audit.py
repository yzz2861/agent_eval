"""
Tests for the single-pass audit (DBF.audit()).
"""
import os
import json
import struct
import subprocess
import sys

import pytest

from dbfread import DBF, AuditReport
from dbfread.exceptions import (AuditStateConflict,
                                AuditVerificationError,
                                ReadBudgetExceeded)

FIELD_LENGTH = 10
RECORD_LENGTH = 1 + FIELD_LENGTH
HEADER_LENGTH = 32 + 32 + 1


def make_dbf(path, declared, live=0, deleted=0, bad=0,
             truncate_last=False, terminator=True, tail_garbage=b'',
             partial_row=b''):
    """Build a minimal DBF file with one character field NAME C(10).

    ``declared`` is the record count written to the header.  The file
    gets ``live`` normal records, ``deleted`` deleted records and
    ``bad`` records with an unknown separator byte (appended in that
    order).
    """
    header = struct.pack(
        '<BBBBLHHHBBLLLBBH',
        0x03,          # dbversion
        26, 12, 10,    # date
        declared,
        HEADER_LENGTH,
        RECORD_LENGTH,
        0, 0, 0, 0, 0, 0, 0, 0, 0)
    field = struct.pack(
        '<11scLBBHBBBB7sB',
        b'NAME\0\0\0\0\0\0\0', b'C', 0, FIELD_LENGTH,
        0, 0, 0, 0, 0, 0, b'\0' * 7, 0)

    rows = []
    for i in range(live):
        rows.append(b' ' + ('rec{:07d}'.format(i)).encode('ascii'))
    for i in range(deleted):
        rows.append(b'*' + ('del{:07d}'.format(i)).encode('ascii'))
    for i in range(bad):
        rows.append(b'#' + ('bad{:07d}'.format(i)).encode('ascii'))

    data = header + field + b'\r' + b''.join(rows)
    if truncate_last:
        data = data[:-4]
    data += partial_row
    if terminator:
        data += b'\x1a'
    data += tail_garbage

    with open(str(path), 'wb') as outfile:
        outfile.write(data)
    return str(path)


def test_audit_counts_tail_and_budget(tmp_path):
    # Header claims 7500 records but only 7000 are in the file.
    filename = make_dbf(tmp_path / 'copy.dbf', declared=7500, live=7000)
    file_size = os.path.getsize(filename)
    checkpoint = str(tmp_path / 'copy.audit.json')

    table = DBF(filename)
    with table.audit(checkpoint=checkpoint) as audit:
        records = list(audit)
    report = audit.report

    # Normal consumption got the 7000 actual records.
    assert len(records) == 7000
    assert records[0]['NAME'] == 'rec0000000'

    # The audit reports declared, complete, deleted and unconfirmed.
    assert report.declared_records == 7500
    assert report.complete_records == 7000
    assert report.deleted_records == 0
    assert report.unconfirmed_records == 500
    assert report.unconfirmed_ranges == []

    # The tail starts right after the last record and holds only the
    # 0x1a terminator byte.
    tail_start = HEADER_LENGTH + 7000 * RECORD_LENGTH
    assert report.tail_range == (tail_start, file_size)
    assert report.tail_bytes == 1
    assert report.finished

    # Consumption and review together stay within the read budget.
    assert report.bytes_read <= 1.2 * file_size
    assert report.bytes_read == file_size - HEADER_LENGTH

    # The checkpoint holds the same state and verifies in this and
    # any other process.
    loaded = AuditReport.load(checkpoint)
    assert loaded == report
    assert loaded.verify(filename)
    assert loaded.verify(filename, deep=True)


def test_audit_counts_deleted_records(tmp_path):
    filename = make_dbf(tmp_path / 't.dbf', declared=15, live=10,
                        deleted=5)
    table = DBF(filename)
    with table.audit() as audit:
        records = list(audit)
    report = audit.report

    assert len(records) == 10
    assert report.complete_records == 10
    assert report.deleted_records == 5
    assert report.confirmed_records == 15
    assert report.unconfirmed_records == 0


def test_audit_flags_unconfirmable_rows(tmp_path):
    # Two rows with a garbage separator byte plus a truncated record
    # at the end of the file.
    filename = make_dbf(tmp_path / 't.dbf', declared=13, live=10,
                        bad=2, truncate_last=True, terminator=False)
    file_size = os.path.getsize(filename)
    table = DBF(filename)
    with table.audit() as audit:
        records = list(audit)
    report = audit.report

    assert len(records) == 10
    assert report.complete_records == 10
    assert report.unconfirmed_records == 3

    # The first bad row is reported as an unconfirmed byte range.
    first_bad = HEADER_LENGTH + 10 * RECORD_LENGTH
    assert report.unconfirmed_ranges[0] == (
        first_bad, first_bad + RECORD_LENGTH)

    # The second bad row is truncated (truncate_last) and cannot be
    # confirmed either; the tail covers it to the end of the file.
    last = first_bad + RECORD_LENGTH
    assert report.unconfirmed_ranges[-1] == (last, file_size)
    assert report.tail_range == (last, file_size)


def test_audit_resume_in_another_process(tmp_path):
    filename = make_dbf(tmp_path / 'copy.dbf', declared=7500, live=7000)
    file_size = os.path.getsize(filename)
    checkpoint = str(tmp_path / 'copy.audit.json')

    # First process consumes 3000 records and is interrupted.
    table = DBF(filename)
    with table.audit(checkpoint=checkpoint) as audit:
        for i, _record in enumerate(audit):
            if i == 2999:
                break
    assert audit.report.complete_records == 3000
    assert not audit.report.finished

    saved = AuditReport.load(checkpoint)
    assert saved.complete_records == 3000
    assert saved.next_offset == HEADER_LENGTH + 3000 * RECORD_LENGTH

    # A different process resumes from the checkpoint.
    script = (
        'import json;'
        'from dbfread import DBF;'
        't = DBF({!r});'
        'a = t.audit(checkpoint={!r});'
        'n = sum(1 for _ in a);'
        'r = a.report;'
        'print(json.dumps(dict(n=n, complete=r.complete_records,'
        ' bytes_read=r.bytes_read, finished=r.finished)))'
    ).format(filename, checkpoint)
    output = subprocess.check_output(
        [sys.executable,
         '-c', 'import sys; sys.path.insert(0, {!r}); '.format(os.getcwd()) + script],
    )
    result = json.loads(output.decode(
        'ascii').strip().splitlines()[-1])

    # The second process only read the remaining 4000 records; the
    # cumulative read of both processes stays within the budget.
    assert result['n'] == 4000
    assert result['complete'] == 7000
    assert result['finished']
    assert result['bytes_read'] <= 1.2 * file_size
    assert result['bytes_read'] == file_size - HEADER_LENGTH

    # The final checkpoint still verifies against the file.
    assert AuditReport.load(checkpoint).verify(filename)


def test_checkpoint_not_overwritten_by_other_version(tmp_path):
    filename = make_dbf(tmp_path / 'copy.dbf', declared=10, live=10)
    checkpoint = str(tmp_path / 'copy.audit.json')

    table = DBF(filename)
    with table.audit(checkpoint=checkpoint) as audit:
        list(audit)
    report = audit.report
    assert report.finished

    # Saving the same state again is a no-op.
    report.save(checkpoint)

    # A different finished state must not overwrite the checkpoint.
    other = AuditReport.from_dict(dict(report.to_dict(),
                                       complete_records=9))
    with pytest.raises(AuditStateConflict):
        other.save(checkpoint)

    # A checkpoint from another version of the file cannot be
    # resumed or overwritten.
    other_file = make_dbf(tmp_path / 'copy.dbf'.replace('copy', 'v2'),
                          declared=11, live=11)
    with pytest.raises(AuditStateConflict):
        DBF(other_file).audit(checkpoint=checkpoint)
    with pytest.raises(AuditStateConflict):
        DBF(other_file).audit().report.save(checkpoint)

    # The checkpoint is untouched.
    assert AuditReport.load(checkpoint) == report


def test_checkpoint_regression_rejected(tmp_path):
    filename = make_dbf(tmp_path / 't.dbf', declared=10, live=10)
    checkpoint = str(tmp_path / 't.audit.json')

    table = DBF(filename)
    with table.audit(checkpoint=checkpoint) as audit:
        for i, _record in enumerate(audit):
            if i == 4:
                break

    # An older state (fewer records consumed) must not replace the
    # newer checkpoint.
    stale = AuditReport.from_dict(
        dict(audit.report.to_dict(), complete_records=2,
             next_offset=HEADER_LENGTH + 2 * RECORD_LENGTH))
    with pytest.raises(AuditStateConflict):
        stale.save(checkpoint)


def test_read_budget_enforced(tmp_path):
    filename = make_dbf(tmp_path / 't.dbf', declared=100, live=100)
    table = DBF(filename)
    audit = table.audit(max_read_ratio=0.5)
    with pytest.raises(ReadBudgetExceeded):
        list(audit)


def test_verify_detects_changed_file(tmp_path):
    filename = make_dbf(tmp_path / 't.dbf', declared=10, live=10)
    checkpoint = str(tmp_path / 't.audit.json')

    table = DBF(filename)
    with table.audit(checkpoint=checkpoint) as audit:
        list(audit)
    report = AuditReport.load(checkpoint)
    assert report.verify(filename)

    with open(filename, 'ab') as outfile:
        outfile.write(b'extra')
    with pytest.raises(AuditVerificationError):
        report.verify(filename)


def test_normal_iteration_unaffected(tmp_path):
    # len() and iteration still only see the actual records.
    filename = make_dbf(tmp_path / 't.dbf', declared=7500, live=7000)
    table = DBF(filename)
    assert len(table) == 7000
    assert len(list(table)) == 7000


def test_audit_flags_truncated_record(tmp_path):
    # The file ends in the middle of what should be a record.
    filename = make_dbf(tmp_path / 't.dbf', declared=3, live=2,
                        partial_row=b' abc', terminator=False)
    file_size = os.path.getsize(filename)
    table = DBF(filename)
    with table.audit() as audit:
        records = list(audit)
    report = audit.report

    assert len(records) == 2
    assert report.complete_records == 2
    assert report.unconfirmed_records == 1

    partial = HEADER_LENGTH + 2 * RECORD_LENGTH
    assert report.unconfirmed_ranges == [(partial, file_size)]
    assert report.tail_range == (partial, file_size)
    assert report.finished
