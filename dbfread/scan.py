"""
Streaming physical-record scanning for DBF-like files.

The regular :class:`dbfread.DBF` API follows the formal record width stored
in the header.  Some offline exports place a fixed number of padding bytes
after every physical record position.  The scanner in this module uses the
complete physical stride (formal record width plus tail padding) and keeps
only one record in memory at a time.
"""

from collections import namedtuple


ACTIVE = 'active'
DELETED = 'deleted'
INCOMPLETE = 'incomplete'
INVALID_MARKER = 'invalid_marker'

_STATES = (ACTIVE, DELETED, INCOMPLETE, INVALID_MARKER)


RecordDiagnostic = namedtuple('RecordDiagnostic', [
    'code', 'filename', 'record_number', 'physical_index', 'offset',
    'expected_length', 'received_length', 'missing_bytes', 'message',
])


class PhysicalRecord(namedtuple('PhysicalRecord', [
        'number', 'index', 'offset', 'marker', 'state', 'complete',
        'deleted', 'data', 'raw', 'diagnostic'])):
    """One physical record position.

    ``data`` contains the parsed fields for complete records.  It is
    ``None`` for an incomplete or otherwise invalid position.
    """

    __slots__ = ()

    @property
    def record_number(self):
        return self.number

    @property
    def is_active(self):
        return self.state == ACTIVE

    @property
    def is_deleted(self):
        return self.state == DELETED

    @property
    def is_complete(self):
        return self.complete

    @property
    def is_bad(self):
        return self.diagnostic is not None

    def __getitem__(self, key):
        if isinstance(key, str):
            if self.data is None:
                raise KeyError(key)
            return self.data[key]
        return super(PhysicalRecord, self).__getitem__(key)

    def get(self, key, default=None):
        if self.data is None:
            return default
        return self.data.get(key, default)

    def keys(self):
        if self.data is None:
            return []
        return self.data.keys()


class RecordScanner(object):
    """Iterable scanner which counts record states while delivering rows.

    Consuming the scanner once populates ``counts`` and ``diagnostics``.
    Iterating again starts a fresh scan and resets those collections.
    """

    def __init__(self, table, tail_padding=None, parse=True,
                 include_raw=False, recfactory=None):
        if not hasattr(table, '_iter_physical_records'):
            raise TypeError('RecordScanner requires a DBF table')

        self.table = table
        self.tail_padding = tail_padding
        self.parse = parse
        self.include_raw = include_raw
        self.recfactory = recfactory
        self.diagnostics = []
        self.counts = self._empty_counts()

    @staticmethod
    def _empty_counts():
        return dict((state, 0) for state in _STATES)

    @property
    def records(self):
        return self

    @property
    def total_positions(self):
        return sum(self.counts.values())

    @property
    def complete_count(self):
        return self.counts[ACTIVE] + self.counts[DELETED]

    @property
    def active_count(self):
        return self.counts[ACTIVE]

    @property
    def deleted_count(self):
        return self.counts[DELETED]

    @property
    def incomplete_count(self):
        return self.counts[INCOMPLETE]

    def __iter__(self):
        self.diagnostics = []
        self.counts = self._empty_counts()
        return self._iterate()

    def _iterate(self):
        records = self.table._iter_physical_records(
            tail_padding=self.tail_padding,
            parse=self.parse,
            include_raw=self.include_raw,
            recfactory=self.recfactory)

        for record in records:
            self.counts[record.state] += 1
            if record.diagnostic is not None:
                self.diagnostics.append(record.diagnostic)
            yield record


def scan_dbf(filename, tail_padding=None, parse=True, include_raw=False,
             recfactory=None, **table_options):
    """Open a DBF file and return a streaming :class:`RecordScanner`."""
    from .dbf import DBF

    table = DBF(filename, **table_options)
    return RecordScanner(
        table,
        tail_padding=tail_padding,
        parse=parse,
        include_raw=include_raw,
        recfactory=recfactory)


def iter_physical_records(table, tail_padding=None, **options):
    """Yield :class:`PhysicalRecord` events directly from a DBF table."""
    return table._iter_physical_records(
        tail_padding=tail_padding, **options)
