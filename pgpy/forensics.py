"""Forensic timeline helpers for OpenPGP signatures and receiver journals."""
from __future__ import annotations

from datetime import datetime
from datetime import timedelta
from datetime import timezone
import hashlib
import numbers

__all__ = ['ForensicMapping',
           'ForensicClock',
           'TimeInterval',
           'ClockConflict',
           'ForensicReport',
           'ForensicTimeChainEntry',
           'ForensicTimeChain',
           'ForensicTimeChainReport',
           'build_forensic_time_chain',
           'forensic_time_chain',
           'generate_forensic_time_chain',
           '_timedelta',
           '_coerce_time',
           '_creation_time_subpackets',
           '_hashed_creation',
           '_declared_clock',
           '_journal_clock',
           '_first_value',
           '_record_parts',
           '_explicit_id',
           '_content_id',
           '_stable_id']

DEFAULT_TOLERANCE = timedelta(seconds=60)

_SIGNATURE_KEYS = ('signature', 'signed', 'signed_time', 'declaration',
                   'declared', 'declared_time', 'signature_time',
                   'approval', 'packet')
_JOURNAL_KEYS = ('journal', 'sealed_journal', 'receiver_journal', 'receipt',
                 'archive', 'archived', 'seal', 'sealed', 'sealed_time',
                 'sealed_timestamp', 'journal_time', 'diary', 'sealed_diary',
                 'custody_journal')
_ID_KEYS = ('id', 'entry_id', 'record_id', 'reference')


class ForensicMapping(dict):
    """Dictionary that also exposes its keys as backend-friendly attributes."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, name, value):
        self[name] = value

    def __delattr__(self, name):
        try:
            del self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def to_dict(self):
        def convert(value):
            if isinstance(value, ForensicMapping):
                return {key: convert(item) for key, item in value.items()}
            if isinstance(value, (list, tuple)):
                return [convert(item) for item in value]
            return value

        return convert(self)


class ForensicClock(ForensicMapping):
    """A timestamp observed from one evidence source."""

    def __init__(self, source, timestamp, *, hashed=None, trusted=None):
        super(ForensicClock, self).__init__()
        self.source = source
        self.kind = source
        self.origin = 'declaration' if source == 'signature_declaration' else 'journal'
        self.timestamp = timestamp
        if hashed is not None:
            self.hashed = hashed
        if trusted is not None:
            self.trusted = trusted


class TimeInterval(ForensicMapping):
    """The inclusive bounds and width implied by two clock observations."""

    def __init__(self, start, end, width):
        super(TimeInterval, self).__init__()
        self.start = start
        self.end = end
        self.width = width


class ClockConflict(ForensicMapping):
    """Two clocks whose difference exceeds the accepted clock tolerance."""

    def __init__(self, entry_id, declared, journal, delta, tolerance):
        super(ClockConflict, self).__init__()
        self.entry_id = entry_id
        self.declared = declared
        self.journal = journal
        self.delta = delta
        self.tolerance = tolerance


class ForensicTimeChainEntry(ForensicMapping):
    """Normalized evidence entry and the forensic findings attached to it."""

    def __init__(self, entry_id, clocks, interval=None, missing_sources=None,
                 narrow_interval=False, clock_conflict=None):
        super(ForensicTimeChainEntry, self).__init__()
        self.id = entry_id
        self.entry_id = entry_id
        self.clocks = clocks
        self.interval = interval
        self.missing_sources = missing_sources or []
        self.narrow_interval = narrow_interval
        self.clock_conflict = clock_conflict


class ForensicReport(ForensicMapping):
    """Serializable result returned to a case-management backend."""

    def __init__(self, entries, intervals, missing_sources, narrow_intervals,
                 clock_conflicts, contradictory_evidence, tolerance):
        super(ForensicReport, self).__init__()
        self.entries = entries
        self.intervals = intervals
        self.missing_sources = missing_sources
        self.narrow_intervals = narrow_intervals
        self.clock_conflicts = clock_conflicts
        self.conflicts = clock_conflicts
        self.contradictory_evidence = contradictory_evidence
        self.tolerance = tolerance


ForensicTimeChain = ForensicReport
ForensicTimeChainReport = ForensicReport


def _timedelta(value, name):
    if value is None:
        return DEFAULT_TOLERANCE
    if isinstance(value, timedelta):
        return value
    if isinstance(value, numbers.Real):
        return timedelta(seconds=float(value))
    raise TypeError('{} must be a timedelta or number of seconds'.format(name))


def _coerce_time(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, numbers.Real):
        return datetime.fromtimestamp(float(value), timezone.utc)
    if isinstance(value, (bytes, bytearray)):
        return datetime.fromtimestamp(int.from_bytes(value, 'big'), timezone.utc)
    raise TypeError('Unsupported timestamp type: {}'.format(type(value).__name__))


def _creation_time_subpackets(packet):
    subpackets = getattr(packet, 'subpackets', None)
    if subpackets is None:
        return []
    return list(subpackets['CreationTime']) if 'CreationTime' in subpackets else []


def _hashed_creation(packet):
    subpackets = getattr(packet, 'subpackets', None)
    if subpackets is None or not hasattr(subpackets, '_hashed_sp'):
        return []
    return [
        subpacket
        for (name, _), subpacket in subpackets._hashed_sp.items()
        if name == 'CreationTime'
    ]


def _declared_clock(source):
    if source is None:
        return None

    if isinstance(source, ForensicClock):
        clock = ForensicClock(source.source, _coerce_time(source.timestamp),
                              hashed=source.get('hashed'),
                              trusted=source.get('trusted'))
        return clock if clock.timestamp is not None else None

    timestamp = None
    hashed = None

    if isinstance(source, (datetime, numbers.Real, bytes, bytearray)):
        timestamp = _coerce_time(source)
        hashed = False
    elif source.__class__.__name__ == 'PGPSignature':
        signature_packet = source._signature
        hashed_packets = _hashed_creation(signature_packet)
        creation_packets = _creation_time_subpackets(signature_packet)
        selected = hashed_packets[-1] if hashed_packets else (creation_packets[-1] if creation_packets else None)
        if selected is not None:
            timestamp = _coerce_time(selected.created)
            hashed = bool(hashed_packets)
    elif hasattr(source, 'created'):
        timestamp = _coerce_time(getattr(source, 'created'))
        hashed = source.__class__.__name__ == 'CreationTime'
    elif hasattr(source, 'mtime'):
        timestamp = _coerce_time(getattr(source, 'mtime'))
        hashed = False

    if timestamp is None and hasattr(source, 'subpackets'):
        hashed_packets = _hashed_creation(source)
        creation_packets = _creation_time_subpackets(source)
        selected = hashed_packets[-1] if hashed_packets else (creation_packets[-1] if creation_packets else None)
        if selected is not None:
            timestamp = _coerce_time(selected.created)
            hashed = bool(hashed_packets)

    if timestamp is None:
        return None

    return ForensicClock('signature_declaration', timestamp,
                         hashed=bool(hashed), trusted=bool(hashed))


def _journal_clock(source):
    if source is None:
        return None

    if isinstance(source, ForensicClock):
        clock = ForensicClock(source.source, _coerce_time(source.timestamp),
                              hashed=source.get('hashed'),
                              trusted=source.get('trusted'))
        return clock if clock.timestamp is not None else None

    timestamp = None
    if isinstance(source, datetime) or isinstance(source, numbers.Real) or isinstance(source, (bytes, bytearray)):
        timestamp = _coerce_time(source)
    elif isinstance(source, dict):
        for key in ('timestamp', 'time', 'sealed_at', 'received_at', 'recorded_at', 'mtime', 'created'):
            if key in source:
                timestamp = _coerce_time(source[key])
                if timestamp is not None:
                    break
    elif hasattr(source, 'mtime'):
        timestamp = _coerce_time(getattr(source, 'mtime'))
    elif hasattr(source, 'created'):
        timestamp = _coerce_time(getattr(source, 'created'))

    if timestamp is None:
        return None

    return ForensicClock('receiver_sealed_journal', timestamp,
                         hashed=False, trusted=False)


def _first_value(record, keys):
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


def _record_parts(record):
    if isinstance(record, dict):
        entry_id = _first_value(record, _ID_KEYS)
        signature = _first_value(record, _SIGNATURE_KEYS)
        journal = _first_value(record, _JOURNAL_KEYS)
        if signature is None and journal is None:
            explicit = {key: value for key, value in record.items() if key not in set(_ID_KEYS)}
            if len(explicit) == 1:
                signature, = explicit.values()
        return entry_id, signature, journal

    if isinstance(record, (tuple, list)) and not isinstance(record, (bytes, bytearray)):
        if len(record) == 2:
            signature, journal = record
            return None, signature, journal
        if len(record) == 3:
            return tuple(record)
        raise ValueError('A tuple entry must contain (signature, journal) or (id, signature, journal)')

    return None, record, None


def _explicit_id(record):
    entry_id, _, _ = _record_parts(record)
    if entry_id is not None:
        return str(entry_id)
    return None


def _content_id(clocks):
    clock_text = '|'.join(clock.source + ':' + clock.timestamp.isoformat() for clock in clocks)
    if not clock_text:
        clock_text = 'no-clock'
    return hashlib.sha256(clock_text.encode('utf-8')).hexdigest()[:16]


def _stable_id(content_id, ordinal):
    return 'entry-{:04d}-{}'.format(ordinal, content_id)


def build_forensic_time_chain(records, tolerance=DEFAULT_TOLERANCE,
                              narrow_interval_threshold=None):
    """Build an order-independent forensic chain from declarations and journals.

    ``narrow_interval_threshold`` defaults to ``tolerance`` and accepts either a
    :class:`datetime.timedelta` or seconds as a real number.
    """
    tolerance = _timedelta(tolerance, 'tolerance')
    narrow_threshold = _timedelta(narrow_interval_threshold,
                                  'narrow_interval_threshold')
    if tolerance < timedelta(0) or narrow_threshold < timedelta(0):
        raise ValueError('Time thresholds cannot be negative')

    normalized = []
    seen_ids = set()

    provisional = []
    for record in records:
        entry_id, signature_source, journal_source = _record_parts(record)
        declared = _declared_clock(signature_source)
        journal = _journal_clock(journal_source)
        clocks = [clock for clock in (declared, journal) if clock is not None]

        provisional.append((_explicit_id(record), clocks, declared, journal))

    automatic = sorted((_content_id(clocks) for entry_id, clocks, _, _ in provisional if entry_id is None))
    automatic_ids = {
        content_id: _stable_id(content_id, ordinal)
        for ordinal, content_id in enumerate(automatic, start=1)
    }

    for explicit_id, clocks, declared, journal in provisional:
        entry_id = explicit_id or automatic_ids[_content_id(clocks)]
        if entry_id in seen_ids:
            raise ValueError('Duplicate forensic entry id: {}'.format(entry_id))
        seen_ids.add(entry_id)

        missing_sources = []
        if declared is None:
            missing_sources.append('signature_declaration')
        if journal is None:
            missing_sources.append('receiver_sealed_journal')

        interval = None
        narrow_interval = False
        conflict = None

        if len(clocks) == 2:
            first = min(declared.timestamp, journal.timestamp)
            last = max(declared.timestamp, journal.timestamp)
            width = last - first
            interval = TimeInterval(first, last, width)
            narrow_interval = width < narrow_threshold
            if width > tolerance:
                conflict = ClockConflict(entry_id, declared, journal, width, tolerance)

        normalized.append(ForensicTimeChainEntry(
            entry_id, clocks, interval=interval,
            missing_sources=missing_sources,
            narrow_interval=narrow_interval,
            clock_conflict=conflict))

    normalized.sort(key=lambda entry: entry.id)

    intervals = [entry.interval for entry in normalized if entry.interval is not None]
    missing_sources = [
        ForensicMapping(entry_id=entry.id, sources=entry.missing_sources)
        for entry in normalized if entry.missing_sources
    ]
    narrow_intervals = [
        ForensicMapping(entry_id=entry.id, interval=entry.interval)
        for entry in normalized if entry.narrow_interval
    ]
    clock_conflicts = [entry.clock_conflict for entry in normalized if entry.clock_conflict is not None]

    return ForensicReport(
        normalized, intervals, missing_sources, narrow_intervals,
        clock_conflicts, [conflict.entry_id for conflict in clock_conflicts],
        tolerance)


def generate_forensic_time_chain(records, tolerance=DEFAULT_TOLERANCE,
                                 narrow_interval_threshold=None):
    """Backward-friendly alias for :func:`build_forensic_time_chain`."""
    return build_forensic_time_chain(records, tolerance=tolerance,
                                     narrow_interval_threshold=narrow_interval_threshold)


def forensic_time_chain(records, tolerance=DEFAULT_TOLERANCE,
                        narrow_interval_threshold=None):
    """Backward-friendly alias for :func:`build_forensic_time_chain`."""
    return build_forensic_time_chain(records, tolerance=tolerance,
                                     narrow_interval_threshold=narrow_interval_threshold)
