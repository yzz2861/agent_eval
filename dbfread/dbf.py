"""
Class to read DBF files.
"""
import os
import sys
import datetime
import platform
import collections
import contextlib

from .ifiles import ifind
from .struct_parser import StructParser
from .field_parser import FieldParser
from .memo import find_memofile, open_memofile, FakeMemoFile
from .codepages import guess_encoding
from .dbversions import get_dbversion_string
from .exceptions import (DBFNotFound, MissingMemoFile, MemoReadError,
                         UnknownFieldError)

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
                 fields=None,
                 memo_errors='isolate'):

        self.encoding = encoding
        self.ignorecase = ignorecase
        self.lowernames = lowernames
        self.parserclass = parserclass
        self.raw = raw
        self.ignore_missing_memofile = ignore_missing_memofile
        self.char_decode_errors = char_decode_errors
        self.requested_fields = self._normalize_field_selection(fields)
        self.projection = self.requested_fields is not None
        if memo_errors not in ('isolate', 'raise'):
            raise ValueError(
                "memo_errors must be 'isolate' or 'raise', got {!r}"
                .format(memo_errors))
        self.memo_error_policy = memo_errors
        self.selected_fields = []
        self._memo_missing_error = None

        if recfactory is None:
            self.recfactory = lambda items: items
        else:
            self.recfactory = recfactory

        # Name part before .dbf is the table name
        self.name = os.path.basename(filename)
        self.name = os.path.splitext(self.name)[0].lower()
        self._records = None
        self._deleted = None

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
            self.selected_fields = self._resolve_selected_fields()

            try:
                self.date = datetime.date(expand_year(self.header.year),
                                          self.header.month,
                                          self.header.day)
            except ValueError:
                # Invalid date or '\x00\x00\x00'.
                self.date = None

        self.memofilename = None
        if self.projection and (self.raw or not self._selected_memo_fields()):
            # A projection containing only ordinary fields never parses
            # memo values, so the sidecar must not be located or opened.
            pass
        else:
            try:
                self.memofilename = self._get_memofilename()
            except MissingMemoFile as error:
                if not self.projection or self.ignore_missing_memofile:
                    raise
                # Keep the table usable for selected ordinary columns.
                # The missing memo value is reported when that field is read.
                self.memofilename = None
                self._memo_missing_error = error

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

    @staticmethod
    def _normalize_field_selection(fields):
        if fields is None:
            return None
        if isinstance(fields, (str, bytes)):
            fields = [fields]
        try:
            selected_fields = list(fields)
        except TypeError:
            raise TypeError(
                'fields must be a field name or an iterable of field names')
        normalized = []
        for field_name in selected_fields:
            if isinstance(field_name, bytes):
                field_name = field_name.decode('ascii')
            if not isinstance(field_name, str):
                raise TypeError(
                    'field names must be strings, got {!r}'
                    .format(type(field_name)))
            normalized.append(field_name)
        return normalized

    def _field_selection_key(self, field_name):
        if self.ignorecase or self.lowernames:
            return field_name.lower()
        return field_name

    def _resolve_selected_fields(self):
        if self.requested_fields is None:
            return list(self.fields)
        resolved = []
        for requested_name in self.requested_fields:
            key = self._field_selection_key(requested_name)
            matches = [
                field for field in self.fields
                if self._field_selection_key(field.name) == key
            ]
            if not matches:
                raise UnknownFieldError(
                    'Unknown DBF field {!r}; available fields: {}'
                    .format(requested_name, ', '.join(self.field_names)))
            if len(matches) > 1:
                raise UnknownFieldError(
                    'Field name {!r} matches multiple DBF fields: {}'
                    .format(requested_name,
                            ', '.join(field.name for field in matches)))
            resolved.append(matches[0])
        return resolved

    def _field_uses_memofile(self, field):
        if field.type in ('M', 'G', 'P'):
            return True
        if field.type == 'B':
            return self.header.dbversion not in (0x30, 0x31, 0x32)
        return False

    def _selected_memo_fields(self):
        return [field for field in self.selected_fields
                if self._field_uses_memofile(field)]

    def select(self, fields=None, **overrides):
        # Return a streaming table restricted to the requested columns.
        if fields is None:
            fields = [field.name for field in self.selected_fields]
        elif isinstance(fields, (str, bytes)):
            fields = [fields]
        options = {
            'encoding': self.encoding,
            'ignorecase': self.ignorecase,
            'lowernames': self.lowernames,
            'parserclass': self.parserclass,
            'recfactory': self.recfactory,
            'raw': self.raw,
            'ignore_missing_memofile': self.ignore_missing_memofile,
            'char_decode_errors': self.char_decode_errors,
            'memo_errors': self.memo_error_policy,
        }
        options.update(overrides)
        return DBF(self.filename, fields=list(fields), **options)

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

        with open(self.filename, 'rb') as infile:
            # Skip to first record.
            infile.seek(self.header.headerlen, 0)

            while True:
                sep = infile.read(1)
                if sep == record_type:
                    count += 1
                    self._skip_record(infile)
                elif sep in (b'\x1a', b''):
                    # End of records.
                    break
                else:
                    self._skip_record(infile)

        return count

    def _memo_read_error(self, field, data, field_parser, record_index,
                         cause, reason=None, error_class=MemoReadError):
        memo_index = None
        if field_parser is not None:
            try:
                memo_index = field_parser._parse_memo_index(data)
            except Exception:
                memo_index = None

        if record_index is None:
            location = 'an unknown record'
            record_number = None
        else:
            record_number = record_index + 1
            location = 'record {} (zero-based {})'.format(
                record_number, record_index)

        message = (
            'unable to read memo field {!r} at {}; memo index {!r}: {}'
            .format(field.name, location, memo_index, cause))
        error = error_class(
            message,
            record_index=record_index,
            record_number=record_number,
            field_name=field.name,
            memo_index=memo_index,
            memo_filename=self.memofilename,
            reason=reason or type(cause).__name__,
        )
        if isinstance(cause, BaseException):
            error.__cause__ = cause
        return error

    def _memo_error_value(self, error):
        if self.memo_error_policy == 'raise':
            raise error
        return error

    def _parse_projected_field(self, field, data, field_parser,
                               record_index):
        if self.raw or not self._field_uses_memofile(field):
            if self.raw:
                return data
            return field_parser.parse(field, data)

        if self._memo_missing_error is not None:
            error = self._memo_read_error(
                field, data, field_parser, record_index,
                self._memo_missing_error, reason='missing_memo_file',
                error_class=MissingMemoFile)
            return self._memo_error_value(error)

        try:
            return field_parser.parse(field, data)
        except Exception as exc:
            error = self._memo_read_error(
                field, data, field_parser, record_index, exc)
            return self._memo_error_value(error)

    def _iter_records(self, record_type=b' '):
        with open(self.filename, 'rb') as infile:
            # Skip to first record.
            infile.seek(self.header.headerlen, 0)

            with contextlib.ExitStack() as memo_stack:
                if self.raw:
                    field_parser = None

                    def parse(_, data):
                        return data
                elif self.projection and not self._selected_memo_fields():
                    memofile = None
                    field_parser = self.parserclass(self, memofile)
                    parse = field_parser.parse
                else:
                    memofile = memo_stack.enter_context(
                        self._open_memofile())
                    field_parser = self.parserclass(self, memofile)
                    parse = field_parser.parse

                # Shortcuts for speed.
                skip_record = self._skip_record
                read = infile.read
                selected_ids = (
                    {id(field) for field in self.selected_fields}
                    if self.projection else None)
                physical_record_index = 0

                while True:
                    sep = read(1)
                    if sep in (b' ', b'*'):
                        record_index = physical_record_index
                        physical_record_index += 1
                    else:
                        record_index = None

                    if sep == record_type:
                        if self.projection:
                            values = {}
                            for field in self.fields:
                                if id(field) not in selected_ids:
                                    infile.seek(field.length, os.SEEK_CUR)
                                    continue

                                data = read(field.length)
                                parsed_value = self._parse_projected_field(
                                    field, data, field_parser, record_index)
                                values[id(field)] = parsed_value

                            items = [
                                (field.name, values[id(field)])
                                for field in self.selected_fields
                            ]
                            yield self.recfactory(items)
                        else:
                            items = [
                                (field.name, parse(field, read(field.length)))
                                for field in self.fields
                            ]
                            yield self.recfactory(items)

                    elif sep in (b'\x1a', b''):
                        # End of records.
                        break
                    else:
                        skip_record(infile)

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
