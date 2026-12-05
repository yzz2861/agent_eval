"""
Offline, streaming comparison of two ordered JSON arrays of records.

The two input documents are top-level JSON arrays whose elements are JSON
objects ("records"). Records are matched against each other by the value of
a configurable device field, and both arrays are expected to be ordered by
that field. Only a bounded amount of out-of-order records is buffered on each
side, so memory usage stays low even when the input files have very different
sizes.

Everything is decoded incrementally with :mod:`ijson`: records are streamed
out of each file one at a time, and comparison :class:`MergeEvent` objects are
yielded as soon as the relevant evidence is available. A truncated input file
therefore does not destroy the report -- it ends at the last device that could
be fully aligned, and an :class:`TruncatedInput` event records where parsing
stopped.

Main API:

- :func:`merge_diff`: generator yielding :class:`MergeEvent` objects.
- :func:`compare_paths`: convenience wrapper reading two file paths.
- :class:`DiffReport`: collect events and produce a human-readable report.
"""
from dataclasses import dataclass

import ijson
from ijson.common import IncompleteJSONError


DEFAULT_KEY_FIELD = 'device_id'
"""
Name of the record field whose value identifies a device and is used to match
records coming from the two inputs.
"""

DEFAULT_WINDOW = 100
"""
Maximum number of records buffered on each side while looking for an
out-of-order match. A record that cannot be matched within this window is
reported as missing.
"""

_PEEK_CHUNK_SIZE = 256
"""Maximum number of bytes buffered while validating an input's root shape."""


class InvalidInputError(ValueError):
    """Raised when an input document does not contain a top-level JSON array."""


@dataclass(frozen=True)
class MergeEvent:
    """Base class of all events emitted by :func:`merge_diff`."""


@dataclass(frozen=True)
class InvalidShape(MergeEvent):
    """
    Emitted for an array element that is not a JSON object, that has no device
    field, or whose device field is explicitly ``null``. Such records cannot
    participate in alignment and are skipped.

    ``side`` is ``"left"`` or ``"right"``, ``index`` is the zero-based
    position of the element inside its array, and ``reason`` is one of
    ``"not_an_object"``, ``"missing_key"`` or ``"null_key"``.
    """
    side: str
    index: int
    reason: str
    record: object


@dataclass(frozen=True)
class Reordered(MergeEvent):
    """
    Emitted when a device is found inside the bounded reorder window instead
    of at the front of its stream. ``distance`` is how many positions the
    record was away from the head of the stream when it got matched.
    """
    side: str
    device: object
    distance: int


@dataclass(frozen=True)
class MissingRecord(MergeEvent):
    """
    A record present on one side has no counterpart on the other side.

    This is an explicit "proof of absence": the whole bounded reorder window
    (or, at end of stream, every remaining record) was inspected without
    finding the device. ``side`` indicates where the record *was* found; the
    other side is the one missing it.
    """
    side: str
    device: object
    record: dict
    window_exhausted: bool


@dataclass(frozen=True)
class FieldDifference(MergeEvent):
    """A field shared by two aligned records holds different values."""
    device: object
    field_name: str
    left_value: object
    right_value: object


@dataclass(frozen=True)
class MissingField(MergeEvent):
    """
    A field exists on one side of an aligned pair but is absent on the other
    side. Absence is reported separately from an explicit JSON ``null`` (see
    :class:`ExplicitNull`).
    """
    device: object
    field_name: str
    side: str
    value: object


@dataclass(frozen=True)
class ExplicitNull(MergeEvent):
    """
    A field is present with an explicit JSON ``null`` on one side of an
    aligned pair while the other side holds a different (non-null) value.
    """
    device: object
    field_name: str
    side: str
    other_value: object


@dataclass(frozen=True)
class TruncatedInput(MergeEvent):
    """
    Emitted when one of the inputs ends before its JSON document is complete.
    Records already decoded are fully compared; the event marks the point at
    which the report stops for that side.
    """
    side: str
    error: str


@dataclass
class _BufferedRecord:
    device: object
    record: dict
    index: int


class _ReplayReader:
    """
    File-like wrapper supporting a single peek-and-replay cycle.

    During the root-shape check the ijson parser pulls data in chunks, so
    every chunk read while :attr:`recording` is true is kept in an in-memory
    buffer. Peek reads are capped at :data:`_PEEK_CHUNK_SIZE` bytes so only the
    beginning of the document is buffered. Once the first parse event has
    been observed the wrapper is re-armed and the buffer is replayed to the
    record parser; after the buffer has been consumed reads go straight
    through to the wrapped stream again, keeping the comparison streaming and
    never rewinding the underlying file.
    """

    def __init__(self, stream):
        self._stream = stream
        self.recording = True
        self._buffer = bytearray()
        self._offset = 0

    def rearm(self):
        """Switch from recording mode into replay mode."""
        self.recording = False
        self._offset = 0

    def read(self, size=-1):
        if self.recording:
            if size is None or size < 0 or size > _PEEK_CHUNK_SIZE:
                size = _PEEK_CHUNK_SIZE
            chunk = self._stream.read(size)
            self._buffer.extend(chunk)
            return chunk
        if self._offset < len(self._buffer):
            available = len(self._buffer) - self._offset
            if size is None or size < 0 or size >= available:
                data = bytes(self._buffer[self._offset:])
                self._offset = len(self._buffer)
                if size is None or size < 0:
                    return data + self._stream.read(size)
                return data
            data = bytes(self._buffer[self._offset:self._offset + size])
            self._offset += size
            return data
        return self._stream.read(size)


class _RecordReader:
    """
    Streams valid records out of one top-level JSON array and buffers the
    bounded reorder window. Invalid array elements are turned into
    :class:`InvalidShape` events instead of entering the window.
    """

    def __init__(self, source, side, key_field, window):
        self.side = side
        self.key_field = key_field
        self.window = window
        self._raw_index = -1
        self._iterator = iter(ijson.items(source, 'item'))
        self.buffer = []
        self.exhausted = False
        self.truncation_error = None

    def _read_one(self):
        """Pull one array element, classifying it as valid or invalid."""
        try:
            record = next(self._iterator)
        except StopIteration:
            self.exhausted = True
            return None
        except IncompleteJSONError as e:
            self.exhausted = True
            self.truncation_error = str(e)
            self._iterator.close()
            return None
        self._raw_index += 1
        if not isinstance(record, dict):
            return InvalidShape(self.side, self._raw_index,
                                'not_an_object', record)
        if self.key_field not in record:
            return InvalidShape(self.side, self._raw_index,
                                'missing_key', record)
        if record[self.key_field] is None:
            return InvalidShape(self.side, self._raw_index,
                                'null_key', record)
        return _BufferedRecord(record[self.key_field], record,
                               self._raw_index)

    def fill(self, full=True):
        """
        Buffer records from the stream. When ``full`` is true the whole
        reorder window is filled (used when searching for an out-of-order
        match); otherwise a single additional record is pulled so an
        immediately missing device can be confirmed lazily.
        """
        events = []
        target = self.window if full else len(self.buffer) + 1
        while not self.exhausted and len(self.buffer) < target:
            item = self._read_one()
            if item is None:
                break
            if isinstance(item, InvalidShape):
                events.append(item)
            else:
                self.buffer.append(item)
        return events

    def pop(self, pos=0):
        return self.buffer.pop(pos)

    def find(self, device):
        for pos, item in enumerate(self.buffer):
            if item.device == device:
                return pos
        return -1


def _ensure_array(source):
    """
    Peek at the first parse event to guarantee the document root is an array,
    then return a replayable stream the caller can parse from scratch.
    """
    if isinstance(source, bytes):
        return source
    if isinstance(source, str):
        raise TypeError(
            'merge_diff expects binary input; encode str payloads to UTF-8 '
            'bytes or pass a binary file object opened in "rb" mode')
    reader = _ReplayReader(source)
    probe = source.read(0)
    if isinstance(probe, str):
        raise TypeError(
            'merge_diff expects binary input; pass a binary file object '
            'opened in "rb" mode instead of a text stream')
    peek = ijson.parse(reader)
    try:
        _prefix, event, _value = next(peek)
    except StopIteration:
        raise InvalidInputError('empty JSON input')
    except IncompleteJSONError:
        raise InvalidInputError('empty JSON input')
    finally:
        peek.close()
    if event != 'start_array':
        raise InvalidInputError(
            'input document must be a top-level JSON array, got %s' % event)
    reader.rearm()
    return reader


def _field_events(device, left_record, right_record):
    """Yield field-level events for a pair of aligned records."""
    field_names = set(left_record).union(right_record)
    for name in sorted(field_names):
        in_left = name in left_record
        in_right = name in right_record
        if in_left and not in_right:
            yield MissingField(device, name, 'left', left_record[name])
            continue
        elif in_right and not in_left:
            yield MissingField(device, name, 'right', right_record[name])
            continue
        left_value = left_record[name]
        right_value = right_record[name]
        if left_value == right_value:
            continue
        if left_value is None:
            yield ExplicitNull(device, name, 'left', right_value)
        elif right_value is None:
            yield ExplicitNull(device, name, 'right', left_value)
        else:
            yield FieldDifference(device, name, left_value, right_value)


def merge_diff(left, right, key_field=DEFAULT_KEY_FIELD,
               window=DEFAULT_WINDOW):
    """
    Compare two ordered JSON arrays of records and yield :class:`MergeEvent`
    objects.

    ``left`` and ``right`` are binary file objects (opened in ``"rb"``
    mode) or raw ``bytes`` payloads, each containing a top-level JSON array
    of JSON objects. Records are matched by their ``key_field`` value. Both
    arrays must be ordered by that value; at most ``window`` records are
    buffered on each side to tolerate bounded reordering.

    The generator never raises :class:`~ijson.common.IncompleteJSONError`:
    truncated inputs terminate the comparison at the last fully aligned
    device and produce a :class:`TruncatedInput` event instead.
    """
    if window < 1:
        raise ValueError('window must be a positive integer')
    left = _ensure_array(left)
    right = _ensure_array(right)
    left_reader = _RecordReader(left, 'left', key_field, window)
    right_reader = _RecordReader(right, 'right', key_field, window)

    # Symmetric bounded merge. Each iteration handles the smaller of the two
    # head devices. It is matched inside the opposite reorder window (lazily
    # extending that window up to its configured size) or, failing that,
    # declared missing on the opposite side. Because only the smaller head can
    # ever be declared missing, every device receives exactly one conclusion.
    while True:
        yield from left_reader.fill()
        yield from right_reader.fill()
        if not left_reader.buffer and not right_reader.buffer:
            break
        if not left_reader.buffer:
            head = right_reader.pop()
            yield MissingRecord('right', head.device, head.record,
                                not right_reader.exhausted)
            continue
        if not right_reader.buffer:
            head = left_reader.pop()
            yield MissingRecord('left', head.device, head.record,
                                not left_reader.exhausted)
            continue

        left_head = left_reader.buffer[0]
        right_head = right_reader.buffer[0]
        if left_head.device == right_head.device:
            left_reader.pop()
            right_reader.pop()
            yield from _field_events(left_head.device,
                                     left_head.record, right_head.record)
            continue

        if left_head.device < right_head.device:
            # The left head is the smallest pending device. Search the right
            # window, extending it one record at a time up to the limit.
            right_pos = right_reader.find(left_head.device)
            while (right_pos < 0 and not right_reader.exhausted and
                   len(right_reader.buffer) < right_reader.window):
                yield from right_reader.fill(full=False)
                right_pos = right_reader.find(left_head.device)
            if right_pos >= 0:
                matched = right_reader.pop(right_pos)
                left_reader.pop()
                yield Reordered('right', matched.device, right_pos)
                yield from _field_events(matched.device,
                                         left_head.record, matched.record)
            else:
                left_reader.pop()
                window_exhausted = (right_reader.exhausted or
                                    len(right_reader.buffer)
                                    >= right_reader.window)
                yield MissingRecord('left', left_head.device,
                                    left_head.record, window_exhausted)
        else:
            left_pos = left_reader.find(right_head.device)
            while (left_pos < 0 and not left_reader.exhausted and
                   len(left_reader.buffer) < left_reader.window):
                yield from left_reader.fill(full=False)
                left_pos = left_reader.find(right_head.device)
            if left_pos >= 0:
                matched = left_reader.pop(left_pos)
                right_reader.pop()
                yield Reordered('left', matched.device, left_pos)
                yield from _field_events(matched.device,
                                         matched.record, right_head.record)
            else:
                right_reader.pop()
                window_exhausted = (left_reader.exhausted or
                                    len(left_reader.buffer)
                                    >= left_reader.window)
                yield MissingRecord('right', right_head.device,
                                    right_head.record, window_exhausted)

    if left_reader.truncation_error is not None:
        yield TruncatedInput('left', left_reader.truncation_error)
    if right_reader.truncation_error is not None:
        yield TruncatedInput('right', right_reader.truncation_error)


def compare_paths(left_path, right_path, key_field=DEFAULT_KEY_FIELD,
                  window=DEFAULT_WINDOW):
    """Open two files and run :func:`merge_diff` on them."""
    with open(left_path, 'rb') as left, open(right_path, 'rb') as right:
        yield from merge_diff(left, right, key_field=key_field,
                              window=window)


class DiffReport:
    """
    Collect :class:`MergeEvent` objects and group them by type. Build one by
    consuming a :func:`merge_diff` generator::

        report = DiffReport.build(merge_diff(left, right))
    """

    def __init__(self):
        self.events = []
        self.invalid_shapes = []
        self.reordered = []
        self.missing_records = []
        self.field_differences = []
        self.missing_fields = []
        self.explicit_nulls = []
        self.truncated_inputs = []

    @classmethod
    def build(cls, events):
        report = cls()
        for event in events:
            report.add(event)
        return report

    def add(self, event):
        self.events.append(event)
        bucket = {
            InvalidShape: self.invalid_shapes,
            Reordered: self.reordered,
            MissingRecord: self.missing_records,
            FieldDifference: self.field_differences,
            MissingField: self.missing_fields,
            ExplicitNull: self.explicit_nulls,
            TruncatedInput: self.truncated_inputs,
        }.get(type(event))
        if bucket is None:
            raise TypeError('unknown merge event type: %r' % type(event))
        bucket.append(event)

    @property
    def ok(self):
        """True when no discrepancies of any kind were found."""
        return not self.events

    def render_lines(self):
        """Return the report as a list of human-readable text lines."""
        return [format_event(event) for event in self.events]

    def render(self):
        """Return the report as a single newline-separated string."""
        return '\n'.join(self.render_lines())


def format_event(event):
    """Render a single :class:`MergeEvent` as a human-readable line."""
    if isinstance(event, InvalidShape):
        return ('invalid shape on %s at index %d: %s' %
                (event.side, event.index, event.reason))
    if isinstance(event, Reordered):
        return ('device %r matched out of order on %s (distance %d)'
                % (event.device, event.side, event.distance))
    if isinstance(event, MissingRecord):
        other = 'right' if event.side == 'left' else 'left'
        proof = 'end of stream' if not event.window_exhausted else             'reorder window exhausted'
        return ('device %r missing on %s (%s)' %
                (event.device, other, proof))
    if isinstance(event, FieldDifference):
        return ('device %r field %r differs: %r != %r' %
                (event.device, event.field_name,
                 event.left_value, event.right_value))
    if isinstance(event, MissingField):
        other = 'right' if event.side == 'left' else 'left'
        return ('device %r field %r missing on %s (present on %s as %r)'
                % (event.device, event.field_name, other, event.side,
                   event.value))
    if isinstance(event, ExplicitNull):
        other = 'right' if event.side == 'left' else 'left'
        return ('device %r field %r is explicitly null on %s but %r on %s'
                % (event.device, event.field_name, event.side,
                   event.other_value, other))
    if isinstance(event, TruncatedInput):
        return ('%s input truncated: %s' % (event.side, event.error))
    raise TypeError('unknown merge event type: %r' % type(event))
