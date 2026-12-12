"""
Class to read DBF files.
"""
import os
import sys
import datetime
import platform
import collections
import logging

from .ifiles import ifind
from .struct_parser import StructParser
from .field_parser import FieldParser
from .memo import find_memofile, open_memofile, FakeMemoFile
from .codepages import guess_encoding
from .dbversions import get_dbversion_string
from .exceptions import DBFNotFound, MissingMemoFile
from .scan import (ACTIVE, DELETED, INCOMPLETE, INVALID_MARKER,
                    PhysicalRecord, RecordDiagnostic, RecordScanner)

logger = logging.getLogger(__name__)

_py_version = (sys.version_info.major, sys.version_info.minor)
_py_impl = platform.python_implementation()
if _py_version >= (3, 7) or (_py_version == (3, 6) and _py_impl == 'CPython'):
    ORDERED_DICT = dict
else:
    ORDERED_DICT = collections.OrderedDict


DBFHeader = StructParser(
    'DBFHeader',
    '<BBBBLHHHBBLLLBBH',
    ['dbversion',
     'year',
     'month',
     'day',
     'numrecords',
     'headerlen',
     'recordlen',
     'reserved1',
     'incomplete_transaction',
     'encryption_flag',
     'free_record_thread',
     'reserved2',
     'reserved3',
     'mdx_flag',
     'language_driver',
     'reserved4',
     ])

DBFField = StructParser(
    'DBFField',
    '<11scLBBHBBBB7sB',
    ['name',
     'type',
     'address',
     'length',
     'decimal_count',
     'reserved1',
     'workarea_id',
     'reserved2',
     'reserved3',
     'set_fields_flag',
     'reserved4',
     'index_field_flag',
     ])


def expand_year(year):
    """Convert 2-digit year to 4-digit year."""

    if year < 80:
        return 2000 + year
    else:
        return 1900 + year


class RecordIterator(object):
    def __init__(self, table, record_type):
        self._record_type = record_type
        self._table = table

    def __iter__(self):
        return self._table._iter_records(self._record_type)

    def __len__(self):
        return self._table._count_records(self._record_type)


class DBF(object):
    """DBF table."""
    def __init__(self, filename, encoding=None, ignorecase=True,
                 lowernames=False,
                 parserclass=FieldParser,
                 recfactory=ORDERED_DICT,
                 load=False,
                 raw=False,
                 ignore_missing_memofile=False,
                 char_decode_errors='strict',
                 tail_padding=None):

        self.encoding = encoding
        self.ignorecase = ignorecase
        self.lowernames = lowernames
        self.parserclass = parserclass
        self.raw = raw
        self.ignore_missing_memofile = ignore_missing_memofile
        self.char_decode_errors = char_decode_errors
        self.tail_padding = tail_padding
        self._detected_tail_padding = None

        if recfactory is None:
            self.recfactory = lambda items: items
        else:
            self.recfactory = recfactory

        # Name part before .dbf is the table name
        self.name = os.path.basename(filename)
        self.name = os.path.splitext(self.name)[0].lower()
        self._records = None
        self._deleted = None
        self.diagnostics = []

        if ignorecase:
            self.filename = ifind(filename)
            if not self.filename:
                raise DBFNotFound('could not find file {!r}'.format(filename))
        else:
            self.filename = filename

        # Filled in by self._read_headers()
        self.memofilename = None
        self.header = None
        self.fields = []       # namedtuples
        self.field_names = []  # strings

        with open(self.filename, mode='rb') as infile:
            self._read_header(infile)
            self._read_field_headers(infile)
            self._check_headers()

            try:
                self.date = datetime.date(expand_year(self.header.year),
                                          self.header.month,
                                          self.header.day)
            except ValueError:
                # Invalid date or '\x00\x00\x00'.
                self.date = None

        self.memofilename = self._get_memofilename()

        if load:
            self.load()

    @property
    def dbversion(self):
        return get_dbversion_string(self.header.dbversion)

    def _get_memofilename(self):
        # Does the table have a memo field?
        field_types = [field.type for field in self.fields]
        if not set(field_types) & set('MGPB'):
            # No memo fields.
            return None

        path = find_memofile(self.filename)
        if path is None:
            if self.ignore_missing_memofile:
                return None
            else:
                raise MissingMemoFile('missing memo file for {}'.format(
                    self.filename))
        else:
            return path

    @property
    def loaded(self):
        """``True`` if records are loaded into memory."""
        return self._records is not None

    def load(self):
        """Load records into memory.

        This loads both records and deleted records. The ``records``
        and ``deleted`` attributes will now be lists of records.

        """
        if not self.loaded:
            self._records = list(self._iter_records(b' '))
            self._deleted = list(self._iter_records(b'*'))

    def unload(self):
        """Unload records from memory.

        The records and deleted attributes will now be instances of
        ``RecordIterator``, which streams records from disk.
        """
        self._records = None
        self._deleted = None

    @property
    def records(self):
        """Records (not included deleted ones). When loaded a list of records,
        when not loaded a new ``RecordIterator`` object.
        """
        if self.loaded:
            return self._records
        else:
            return RecordIterator(self, b' ')

    @property
    def deleted(self):
        """Deleted records. When loaded a list of records, when not loaded a
        new ``RecordIterator`` object.
        """
        if self.loaded:
            return self._deleted
        else:
            return RecordIterator(self, b'*')

    def scan(self, tail_padding=None, parse=True, include_raw=False,
             recfactory=None):
        """Stream physical record positions as ``PhysicalRecord`` events.

        The returned ``RecordScanner`` yields complete active and deleted
        records plus diagnostics for truncated or invalid tail positions.
        It never loads the whole table into memory.
        """
        if tail_padding is None:
            tail_padding = self.tail_padding

        return RecordScanner(
            self,
            tail_padding=tail_padding,
            parse=parse,
            include_raw=include_raw,
            recfactory=recfactory)

    @property
    def errors(self):
        """Diagnostics from the most recent physical scan."""
        return self.diagnostics

    def _read_header(self, infile):
        # Todo: more checks?
        self.header = DBFHeader.read(infile)

        if self.encoding is None:
            try:
                self.encoding = guess_encoding(self.header.language_driver)
            except LookupError:
                self.encoding = 'ascii'

    def _decode_text(self, data):
        return data.decode(self.encoding, errors=self.char_decode_errors)

    def _read_field_headers(self, infile):
        while True:
            sep = infile.read(1)
            if sep in (b'\r', b'\n', b''):
                # End of field headers
                break

            field = DBFField.unpack(sep + infile.read(DBFField.size - 1))

            field.type = chr(ord(field.type))

            # For character fields > 255 bytes the high byte
            # is stored in decimal_count.
            if field.type in 'C':
                field.length |= field.decimal_count << 8
                field.decimal_count = 0

            # Field name is b'\0' terminated.
            field.name = self._decode_text(field.name.split(b'\0')[0])
            if self.lowernames:
                field.name = field.name.lower()

            self.field_names.append(field.name)

            self.fields.append(field)

    def _open_memofile(self):
        if self.memofilename and not self.raw:
            return open_memofile(self.memofilename, self.header.dbversion)
        else:
            return FakeMemoFile(self.memofilename)

    def _check_headers(self):
        field_parser = self.parserclass(self)

        """Check headers for possible format errors."""
        for field in self.fields:

            if field.type == 'I' and field.length != 4:
                message = 'Field type I must have length 4 (was {})'
                raise ValueError(message.format(field.length))

            elif field.type == 'L' and field.length != 1:
                message = 'Field type L must have length 1 (was {})'
                raise ValueError(message.format(field.length))

            elif not field_parser.field_type_supported(field.type):
                # Todo: return as byte string?
                raise ValueError('Unknown field type: {!r}'.format(field.type))

    def _skip_record(self, infile):
        # -1 for the record separator which was already read.
        infile.seek(self.header.recordlen - 1, 1)

    def _count_records(self, record_type=b' '):
        count = 0

        for record in self._iter_physical_records(parse=False):
            if record.complete and record.marker == record_type:
                count += 1

        return count

    def _iter_records(self, record_type=b' '):
        for record in self._iter_physical_records():
            if record.complete and record.marker == record_type:
                yield record.data

    def _resolve_tail_padding(self, infile, tail_padding):
        if tail_padding is None:
            tail_padding = self.tail_padding

        if tail_padding is None:
            if self._detected_tail_padding is None:
                self._detected_tail_padding = \
                    self._detect_tail_padding(infile)
            return self._detected_tail_padding

        padding = int(tail_padding)
        if padding < 0:
            raise ValueError('tail_padding must be a non-negative integer')
        return padding

    def _detect_tail_padding(self, infile):
        start = self.header.headerlen
        formal_length = self.header.recordlen

        if infile.read(1) not in (b' ', b'*'):
            return 0

        try:
            file_size = os.fstat(infile.fileno()).st_size
        except (AttributeError, OSError):
            file_size = None

        probe_count = min(8, max(1, self.header.numrecords - 1))
        best_padding = 0
        best_score = -1

        for padding in range(0, 65):
            score = 0
            for position in range(1, probe_count + 1):
                offset = start + position * (formal_length + padding)
                if file_size is not None and offset >= file_size:
                    break

                infile.seek(offset, os.SEEK_SET)
                marker = infile.read(1)
                if marker in (b' ', b'*', b'\x1a'):
                    score += 1

            if score > best_score:
                best_score = score
                best_padding = padding

        return best_padding if best_score > 0 else 0

    def _record_diagnostic(self, code, position, offset, marker,
                          expected_length, received_length):
        missing_bytes = max(0, expected_length - received_length)
        if code == INCOMPLETE:
            reason = 'record ends before all formal field bytes arrived'
        else:
            reason = 'expected active (0x20) or deleted (0x2a) marker'

        message = (
            '{reason}: {filename} physical record {number} at offset '
            '{offset} (marker={marker!r}); expected {expected} bytes, '
            'received {received}, missing {missing}'.format(
                reason=reason,
                filename=self.filename,
                number=position + 1,
                offset=offset,
                marker=marker,
                expected=expected_length,
                received=received_length,
                missing=missing_bytes))

        return RecordDiagnostic(
            code,
            self.filename,
            position + 1,
            position,
            offset,
            expected_length,
            received_length,
            missing_bytes,
            message)

    def _report_record_diagnostic(self, code, position, offset, marker,
                                  expected_length, received_length):
        diagnostic = self._record_diagnostic(
            code,
            position,
            offset,
            marker,
            expected_length,
            received_length)
        self.diagnostics.append(diagnostic)
        logger.warning(diagnostic.message)
        return diagnostic

    def _iter_physical_records(self, tail_padding=None, parse=True,
                               include_raw=False, recfactory=None):
        if recfactory is None:
            recfactory = self.recfactory

        self.diagnostics = []

        memofile = self._open_memofile() if parse else None

        try:
            with open(self.filename, 'rb') as infile:
                infile.seek(self.header.headerlen, os.SEEK_SET)
                padding = self._resolve_tail_padding(
                    infile, tail_padding)
                stride = self.header.recordlen + padding
                formal_length = self.header.recordlen
                payload_length = formal_length - 1

                if parse and self.raw:
                    def parse_field(field, data):
                        return data
                elif parse:
                    field_parser = self.parserclass(self, memofile)
                    parse_field = field_parser.parse
                else:
                    parse_field = None

                position = 0
                while True:
                    offset = self.header.headerlen + position * stride
                    infile.seek(offset, os.SEEK_SET)
                    marker = infile.read(1)

                    if marker == b'' or marker == b'\x1a':
                        return

                    if marker not in (b' ', b'*'):
                        diagnostic = self._report_record_diagnostic(
                            INVALID_MARKER,
                            position,
                            offset,
                            marker,
                            formal_length,
                            1)
                        yield PhysicalRecord(
                            position + 1,
                            position,
                            offset,
                            marker,
                            INVALID_MARKER,
                            False,
                            False,
                            None,
                            None,
                            diagnostic)
                        position += 1
                        continue

                    payload = infile.read(payload_length)
                    received_length = 1 + len(payload)

                    if len(payload) < payload_length:
                        diagnostic = self._report_record_diagnostic(
                            INCOMPLETE,
                            position,
                            offset,
                            marker,
                            formal_length,
                            received_length)
                        raw_record = marker + payload \
                            if include_raw else None
                        yield PhysicalRecord(
                            position + 1,
                            position,
                            offset,
                            marker,
                            INCOMPLETE,
                            False,
                            marker == b'*',
                            None,
                            raw_record,
                            diagnostic)
                        return

                    raw_record = marker + payload if include_raw else None
                    record_data = None

                    if parse:
                        items = []
                        field_data = b''
                        cursor = 0

                        for field in self.fields:
                            field_size = field.length
                            field_data = payload[
                                cursor:cursor + field_size]
                            cursor += field_size
                            items.append((
                                field.name,
                                parse_field(field, field_data)))

                        record_data = recfactory(items)
                        del items
                        field_data = None

                    state = ACTIVE if marker == b' ' else DELETED
                    yield PhysicalRecord(
                        position + 1,
                        position,
                        offset,
                        marker,
                        state,
                        True,
                        marker == b'*',
                        record_data,
                        raw_record,
                        None)
                    position += 1
        finally:
            if memofile is not None:
                memofile._close()

    def __iter__(self):
        if self.loaded:
            return list.__iter__(self._records)
        else:
            return self._iter_records()

    def __len__(self):
        return len(self.records)

    def __repr__(self):
        if self.loaded:
            status = 'loaded'
        else:
            status = 'unloaded'
        return '<{} DBF table {!r}>'.format(status, self.filename)

    def __enter__(self):
        return self

    def __exit__(self, type, value, traceback):
        self.unload()
        return False
