"""
Single-pass audit of DBF files for migration sign-off.

When a customer hands over a single copy of a DBF file the header may
claim more records than the file actually contains.  len() and normal
iteration only report the records that can be read, so there is no
evidence of how many records were received or where the missing ones
went.

DBF.audit() returns an AuditSession which scans the file in a single
pass.  Iterating the session yields the live records (normal
consumption) while the same pass gathers the audit evidence (review),
so the cumulative number of bytes read stays within a small budget
relative to the file size (default: 1.2x).

The session can write a checkpoint file.  A checkpoint can be resumed
in another process without re-reading the already audited part of the
file, and an existing checkpoint is never overwritten by a different
version of the audit state.
"""
import os
import json
import zlib
import struct
import hashlib
import tempfile

from .exceptions import (
    AuditStateConflict,
    AuditVerificationError,
    ReadBudgetExceeded,
)

CHECKPOINT_FORMAT = 'dbfread-audit/1'
DEFAULT_MAX_READ_RATIO = 1.2
_END_OF_RECORDS = b'\x1a'


def _audit_id(filename, file_size, dbversion, numrecords,
              headerlen, recordlen):
    """Compute a stable identity for one version of a DBF file."""
    parts = [
        os.path.basename(filename).encode('utf-8', 'replace'),
        str(file_size).encode('ascii'),
        str(dbversion).encode('ascii'),
        str(numrecords).encode('ascii'),
        str(headerlen).encode('ascii'),
        str(recordlen).encode('ascii'),
    ]
    return hashlib.sha256(b'\0'.join(parts)).hexdigest()


def _read_header_identity(filename):
    """Read the fields needed for the audit id from the DBF header."""
    with open(filename, 'rb') as infile:
        data = infile.read(12)
    if len(data) < 12:
        raise AuditVerificationError(
            '{!r} is too small to be a DBF file'.format(filename))
    dbversion = data[0]
    numrecords = struct.unpack('<L', data[4:8])[0]
    headerlen, recordlen = struct.unpack('<HH', data[8:12])
    return dbversion, numrecords, headerlen, recordlen


class _CountingReader(object):
    """File wrapper that feeds every byte read to the audit session."""

    def __init__(self, fileobj, session):
        self._fileobj = fileobj
        self._session = session

    def read(self, size=-1):
        data = self._fileobj.read(size)
        self._session._account_read(data)
        return data

    def seek(self, offset, whence=0):
        return self._fileobj.seek(offset, whence)

    def tell(self):
        return self._fileobj.tell()


class AuditReport(object):
    """Evidence gathered by an audit pass over a DBF file.

    Attributes:

    - declared_records: record count claimed by the file header.
    - complete_records: live records fully read and confirmed.
    - deleted_records: records flagged as deleted.
    - unconfirmed_ranges: byte ranges (start, end) that are physically
      present but cannot be confirmed as valid records (unknown
      separator byte or truncated record).
    - tail_range: byte range (start, end) after the last confirmable
      record (terminator byte and any trailing data), or None if the
      audit has not finished.
    - bytes_read: cumulative bytes read from the DBF file by the
      audit (including earlier resumed sessions).
    - crc32: CRC-32 of all bytes read by the audit.
    - finished: True if the scan reached the end of the records.
    """

    def __init__(self, filename, file_size, declared_records,
                complete_records=0, deleted_records=0,
                unconfirmed_ranges=(), next_offset=None,
                tail_start=None, scan_end=None, crc32=0, bytes_read=0,
                finished=False, audit_id=None):
        self.filename = filename
        self.file_size = file_size
        self.declared_records = declared_records
        self.complete_records = complete_records
        self.deleted_records = deleted_records
        self.unconfirmed_ranges = [tuple(r) for r in unconfirmed_ranges]
        self.next_offset = next_offset
        self.tail_start = tail_start
        self.scan_end = scan_end
        self.crc32 = crc32
        self.bytes_read = bytes_read
        self.finished = finished
        self.audit_id = audit_id

    @property
    def confirmed_records(self):
        """Records confirmed in the file (complete + deleted)."""
        return self.complete_records + self.deleted_records

    @property
    def unconfirmed_records(self):
        """Declared records that cannot be confirmed as valid rows."""
        return max(0, self.declared_records - self.confirmed_records)

    @property
    def tail_range(self):
        """Byte range (start, end) after the last confirmed record."""
        if self.tail_start is None:
            return None
        return (self.tail_start, self.file_size)

    @property
    def tail_bytes(self):
        """Number of bytes in the tail range."""
        if self.tail_start is None:
            return None
        return self.file_size - self.tail_start

    def to_dict(self):
        return {
            'format': CHECKPOINT_FORMAT,
            'audit_id': self.audit_id,
            'filename': os.path.basename(self.filename),
            'file_size': self.file_size,
            'declared_records': self.declared_records,
            'complete_records': self.complete_records,
            'deleted_records': self.deleted_records,
            'unconfirmed_ranges': [list(r) for r in self.unconfirmed_ranges],
            'next_offset': self.next_offset,
            'tail_start': self.tail_start,
            'scan_end': self.scan_end,
            'crc32': self.crc32,
            'bytes_read': self.bytes_read,
            'finished': self.finished,
        }

    @classmethod
    def from_dict(cls, data, filename=None):
        if data.get('format') != CHECKPOINT_FORMAT:
            raise AuditVerificationError(
                'unknown checkpoint format {!r}'.format(data.get('format')))
        return cls(
            filename=filename or data.get('filename') or '',
            file_size=data['file_size'],
            declared_records=data['declared_records'],
            complete_records=data['complete_records'],
            deleted_records=data['deleted_records'],
            unconfirmed_ranges=data['unconfirmed_ranges'],
            next_offset=data['next_offset'],
            tail_start=data['tail_start'],
            scan_end=data.get('scan_end'),
            crc32=data['crc32'],
            bytes_read=data['bytes_read'],
            finished=data['finished'],
            audit_id=data['audit_id'],
        )

    @classmethod
    def load(cls, path):
        """Load a checkpoint file written by save()."""
        with open(path, 'r') as infile:
            data = json.load(infile)
        return cls.from_dict(data)

    def save(self, path):
        """Write the report as a checkpoint file.

        The write is atomic.  An existing checkpoint is only replaced
        if it belongs to the same audit (same audit_id) and the new
        state is a continuation of it.  A finished checkpoint is never
        overwritten by a different state; saving the same state again
        is a no-op.

        Raises AuditStateConflict if the existing checkpoint holds a
        different version of the audit state.
        """
        new = self.to_dict()
        if os.path.exists(path):
            with open(path, 'r') as infile:
                old = json.load(infile)
            if old == new:
                # Same state, nothing to do.
                return
            if (old.get('format') != CHECKPOINT_FORMAT
                    or old.get('audit_id') != new['audit_id']):
                raise AuditStateConflict(
                    'checkpoint {!r} belongs to a different audit; '
                    'refusing to overwrite it'.format(path))
            if old.get('finished'):
                raise AuditStateConflict(
                    'checkpoint {!r} already holds a finished audit; '
                    'refusing to overwrite it'.format(path))
            if (old.get('next_offset') is not None
                    and new['next_offset'] is not None
                    and old['next_offset'] > new['next_offset']):
                raise AuditStateConflict(
                    'checkpoint {!r} holds a newer audit state; '
                    'refusing to overwrite it'.format(path))

        dirname = os.path.dirname(os.path.abspath(path))
        fd, tmpname = tempfile.mkstemp(
            prefix='.audit-', suffix='.tmp', dir=dirname)
        try:
            with os.fdopen(fd, 'w') as outfile:
                json.dump(new, outfile, indent=2, sort_keys=True)
                outfile.write('\n')
            os.replace(tmpname, path)
        except BaseException:
            try:
                os.unlink(tmpname)
            except OSError:
                pass
            raise

    def verify(self, filename, deep=False):
        """Verify that this report matches the DBF file `filename`.

        The cheap check (default) compares the file size and the
        header identity recorded in the checkpoint, reading only the
        12-byte header.  With deep=True the audited byte range is
        re-read and its CRC-32 compared, which costs one extra pass
        over the audited range.

        Returns True if the report matches, and raises
        AuditVerificationError otherwise.
        """
        file_size = os.path.getsize(filename)
        if file_size != self.file_size:
            raise AuditVerificationError(
                'file size changed: checkpoint says {}, '
                '{!r} has {}'.format(self.file_size, filename, file_size))

        dbversion, numrecords, headerlen, recordlen = \
            _read_header_identity(filename)
        audit_id = _audit_id(filename, file_size, dbversion, numrecords,
                             headerlen, recordlen)
        if audit_id != self.audit_id:
            raise AuditVerificationError(
                '{!r} does not match the audited file'.format(filename))

        if deep:
            stop = self.scan_end
            if stop is None:
                stop = self.next_offset
            crc = 0
            with open(filename, 'rb') as infile:
                infile.seek(headerlen)
                remaining = stop - headerlen
                while remaining > 0:
                    chunk = infile.read(min(65536, remaining))
                    if not chunk:
                        raise AuditVerificationError(
                            '{!r} ended before the audited '
                            'range'.format(filename))
                    crc = zlib.crc32(chunk, crc)
                    remaining -= len(chunk)
            if crc != self.crc32:
                raise AuditVerificationError(
                    'CRC-32 mismatch: the audited bytes of {!r} '
                    'differ from the checkpoint'.format(filename))

        return True

    def __eq__(self, other):
        if not isinstance(other, AuditReport):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __repr__(self):
        return ('<AuditReport declared={} complete={} deleted={} '
                'unconfirmed={} finished={}>'.format(
                    self.declared_records,
                    self.complete_records,
                    self.deleted_records,
                   self.unconfirmed_records,
                   self.finished))


class AuditSession(object):
    """Single-pass audit of a DBF table.  Created by DBF.audit().

    Iterating the session yields the live records while the audit
    evidence is collected in the same pass.  Use as a context manager
    to make sure the checkpoint is written even if the iteration is
    interrupted:

        with table.audit(checkpoint='copy.audit.json') as audit:
            for record in audit:
                handle(record)
        report = audit.report
    """

    def __init__(self, table, checkpoint=None,
                 max_read_ratio=DEFAULT_MAX_READ_RATIO):
        self.table = table
        self.checkpoint = checkpoint
        self.max_read_ratio = max_read_ratio
        self.file_size = os.path.getsize(table.filename)
        self.max_bytes = int(self.file_size * max_read_ratio)

        header = table.header
        self.audit_id = _audit_id(table.filename, self.file_size,
                                  header.dbversion, header.numrecords,
                                  header.headerlen, header.recordlen)

        # Mutable audit state.
        self.complete_records = 0
        self.deleted_records = 0
        self.unconfirmed_ranges = []
        self.next_offset = header.headerlen
        self.tail_start = None
        self.scan_end = header.headerlen
        self.crc32 = 0
        self.bytes_read = 0
        self.finished = False

        if checkpoint is not None and os.path.exists(checkpoint):
            self._restore(checkpoint)

    def _restore(self, checkpoint):
        report = AuditReport.load(checkpoint)
        if report.audit_id != self.audit_id:
            raise AuditStateConflict(
                'checkpoint {!r} belongs to a different version of '
                'the file; cannot resume'.format(checkpoint))
        self.complete_records = report.complete_records
        self.deleted_records = report.deleted_records
        self.unconfirmed_ranges = [tuple(r) for r in
                                   report.unconfirmed_ranges]
        self.next_offset = report.next_offset
        self.tail_start = report.tail_start
        self.scan_end = report.scan_end
        if self.scan_end is None:
            self.scan_end = report.next_offset
        self.crc32 = report.crc32
        self.bytes_read = report.bytes_read
        self.finished = report.finished

    def _account_read(self, data):
        self.bytes_read += len(data)
        self.crc32 = zlib.crc32(data, self.crc32)
        if self.bytes_read > self.max_bytes:
            raise ReadBudgetExceeded(
                'audit read {} bytes, exceeding the budget of {} '
                'bytes ({:.2f}x file size)'.format(
                    self.bytes_read, self.max_bytes, self.max_read_ratio))

    @property
    def report(self):
        """Current audit state as an AuditReport."""
        return AuditReport(
            filename=self.table.filename,
            file_size=self.file_size,
            declared_records=self.table.header.numrecords,
            complete_records=self.complete_records,
            deleted_records=self.deleted_records,
            unconfirmed_ranges=list(self.unconfirmed_ranges),
            next_offset=self.next_offset,
            tail_start=self.tail_start,
            scan_end=self.scan_end,
            crc32=self.crc32,
            bytes_read=self.bytes_read,
            finished=self.finished,
            audit_id=self.audit_id,
        )

    def save_checkpoint(self):
        """Write the current state to the checkpoint file, if any."""
        if self.checkpoint is not None:
            self.report.save(self.checkpoint)

    def _parse_record(self, parser, body):
        table = self.table
        items = []
        offset = 0
        for field in table.fields:
            data = body[offset:offset + field.length]
            offset += field.length
            if parser is None:
                items.append((field.name, data))
            else:
                items.append((field.name, parser.parse(field, data)))
        return table.recfactory(items)

    def __iter__(self):
        return self._iter()

    def _iter(self):
        table = self.table
        if self.finished:
            return

        recordlen = table.header.recordlen
        with open(table.filename, 'rb') as rawfile, \
                table._open_memofile() as memofile:
            infile = _CountingReader(rawfile, self)
            infile.seek(self.next_offset)

            if table.raw:
                parser = None
            else:
                parser = table.parserclass(table, memofile)

            while True:
                pos = infile.tell()
                sep = infile.read(1)

                if sep == b' ':
                    body = infile.read(recordlen - 1)
                    if len(body) < recordlen - 1:
                        # Truncated record: cannot be confirmed.
                        self.unconfirmed_ranges.append(
                            (pos, pos + 1 + len(body)))
                        self.tail_start = pos
                        break
                    self.complete_records += 1
                    self.next_offset = infile.tell()
                    yield self._parse_record(parser, body)

                elif sep == b'*':
                    body = infile.read(recordlen - 1)
                    if len(body) < recordlen - 1:
                        self.unconfirmed_ranges.append(
                            (pos, pos + 1 + len(body)))
                        self.tail_start = pos
                        break
                    self.deleted_records += 1
                    self.next_offset = infile.tell()

                elif sep in (_END_OF_RECORDS, b''):
                    # End of records.  Everything from here on is tail.
                    self.tail_start = pos
                    break

                else:
                    # Unknown separator byte: this row cannot be
                    # confirmed as a valid record.
                    body = infile.read(recordlen - 1)
                    end = pos + 1 + len(body)
                    self.unconfirmed_ranges.append((pos, end))
                    self.next_offset = end
                    if len(body) < recordlen - 1:
                        self.tail_start = pos
                        break

            # Position where the scan stopped; the CRC-32 covers
            # [headerlen, scan_end).
            self.scan_end = infile.tell()

        self.finished = True
        if self.tail_start is None:
            self.tail_start = self.next_offset
        self.save_checkpoint()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        # Save the breakpoint so another process can resume where
        # this one stopped, even if the scan was interrupted.
        self.save_checkpoint()
        return False

    def __repr__(self):
        return '<AuditSession of {!r} ({})>'.format(
            self.table.filename,
            'finished' if self.finished
            else 'at offset {}'.format(self.next_offset))
