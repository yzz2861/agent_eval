# pcapfile.timeinterpret
"""Optional interpretation of wrapped packet timestamps.

The normal reader deliberately keeps the on-disk representation intact:
``pcap_packet.timestamp`` is the raw second counter and
``pcap_packet.timestamp_us`` is the raw fractional counter (microseconds or
nanoseconds, depending on the file header).  That is useful for compatibility,
but a raw second counter that crosses its recording-system wrap boundary is not
monotonic and cannot simply be sorted.

This module adds an *optional* layer on top of the raw values.  A caller must
state which wrap model and capture window are admissible.  The interpreter
then keeps every interpretation that fits those constraints (and the packet
order), instead of guessing an era from the current date.

The central idea is simple.  For a forward (incrementing) counter with modulus
``M``::

    absolute_seconds = raw_seconds + wraps * M

``wraps`` is not guessed: it is constrained by the capture window, optional
known anchors, and the order in which packets were captured.  ``M`` defaults
to ``2 ** 32`` because that is the width of a classic pcap record header, but
smaller or larger recording-system widths can be supplied explicitly.

Example::

    from pcapfile import savefile, timeinterpret as ti

    cap = savefile.load_savefile(open('wrapped.pcap', 'rb'))
    model = ti.WrapModel(bits=32, max_wraps=2)
    result = cap.interpret_time(window=(4294967000, 4294970000),
                                wrap=model)
    for interpretation in result:
        print(interpretation.wraps, interpretation.total_wraps)

If the constraints cannot all hold, ``result.interpretations`` is empty and
``result.conflicts`` contains a minimal (irreducible) set of caller
constraints that cannot hold together.
"""

from __future__ import division

import datetime as _datetime
import decimal as _decimal
import math as _math


PRECISION_MICROSECOND = 1000000
PRECISION_NANOSECOND = 1000000000

_MICROSECOND = PRECISION_MICROSECOND
_NANOSECOND = PRECISION_NANOSECOND
_INF = float('inf')


class TimeInterpretationError(Exception):
    """Base class for errors raised by the interpretation layer."""


class UnboundedTimeModel(TimeInterpretationError):
    """Raised when the constraints allow infinitely many interpretations.

    The interpreter refuses to invent a capture era.  Supply a capture window,
    an absolute wrap bound, or an anchor for every packet.
    """


class InconsistentTimeModel(TimeInterpretationError):
    """Raised by ``raise_if_conflicted`` when constraints are incompatible."""

    def __init__(self, result):
        self.result = result
        message = 'no feasible timestamp interpretation'
        if result.conflicts:
            message += ': ' + result.conflicts[0].reason
        super(InconsistentTimeModel, self).__init__(message)


def _ceil_div(value, divisor):
    return -((-value) // divisor)


def _floor_div(value, divisor):
    return value // divisor


def _as_decimal(value, unit='seconds', scale=None):
    """Convert a caller supplied time to exact Decimal seconds."""
    if isinstance(value, _decimal.Decimal):
        number = value
    elif isinstance(value, bool):
        raise TypeError('boolean is not a timestamp')
    elif isinstance(value, int):
        number = _decimal.Decimal(value)
    elif isinstance(value, float):
        if _math.isinf(value) or _math.isnan(value):
            raise ValueError('timestamp must be finite')
        number = _decimal.Decimal(str(value))
    elif isinstance(value, _datetime.datetime):
        if value.tzinfo is not None:
            value = value.astimezone(_datetime.timezone.utc).replace(tzinfo=None)
        epoch = _datetime.datetime(1970, 1, 1)
        delta = value - epoch
        number = (_decimal.Decimal(delta.days * 86400 + delta.seconds) +
                  _decimal.Decimal(delta.microseconds) /
                  _decimal.Decimal(PRECISION_MICROSECOND))
    elif isinstance(value, str):
        try:
            number = _decimal.Decimal(value)
        except _decimal.InvalidOperation:
            raise ValueError('invalid timestamp: {0!r}'.format(value))
    elif isinstance(value, (tuple, list)) and len(value) == 2:
        seconds, fraction = value
        if unit == 'ticks':
            raise TypeError('tick timestamps must be scalar tick counts')
        else:
            number = (_decimal.Decimal(str(seconds)) +
                      _decimal.Decimal(str(fraction)) /
                      _decimal.Decimal(scale or PRECISION_MICROSECOND))
    else:
        raise TypeError('unsupported timestamp value: {0!r}'.format(value))

    if unit == 'ticks':
        number = number / _decimal.Decimal(scale or 1)
    elif unit not in ('seconds', 'second', None):
        raise ValueError('unknown time unit: {0!r}'.format(unit))

    if not number.is_finite():
        raise ValueError('timestamp must be finite')
    return number


def _decode_byteorder(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode('ascii')
    value = str(value).lower()
    if value in ('<', 'little', 'le'):
        return 'little'
    if value in ('>', 'big', 'be'):
        return 'big'
    raise ValueError('unsupported byte order: {0!r}'.format(value))


def _coerce_resolution(value):
    if isinstance(value, str):
        value = value.lower()
        if value in ('micro', 'microsecond', 'microseconds', 'us', '1e6'):
            return PRECISION_MICROSECOND
        if value in ('nano', 'nanosecond', 'nanoseconds', 'ns', '1e9'):
            return PRECISION_NANOSECOND
        raise ValueError('unknown timestamp resolution: {0!r}'.format(value))
    value = int(value)
    if value not in (PRECISION_MICROSECOND, PRECISION_NANOSECOND):
        raise ValueError('resolution must be microseconds or nanoseconds')
    return value


def _int_from_bytes(value, byte_order):
    value = bytes(bytearray(value))
    if byte_order == 'little':
        return sum(octet << (8 * index)
                   for index, octet in enumerate(bytearray(value)))
    return sum(octet << (8 * (len(value) - 1 - index))
               for index, octet in enumerate(bytearray(value)))


class WrapModel(object):
    """Description of an admissible counter wrap model.

    Parameters
    ----------
    bits : int
        Width of the raw second counter.  The default is 32 because a classic
        pcap record header stores ``ts_sec`` in 32 bits.
    modulus : int, optional
        Explicit wrap modulus.  If omitted it is ``2 ** bits``.  Supplying a
        non-power-of-two modulus is supported for non-pcap recording systems.
    byte_order : str, optional
        Expected byte order (``'little'`` or ``'big'``).  This is preserved as
        metadata; interpretation itself operates on the decoded counter.
    max_wraps : int, optional
        Maximum number of wrap boundaries crossed *during the capture*.
        This is ``last_wrap - first_wrap`` for a forward counter.
    max_step_wraps : int, optional
        Maximum number of wrap boundaries allowed between adjacent packets.
    max_absolute_wraps : int, optional
        Maximum absolute wrap offset for any packet.  This can make the result
        finite when no capture window is supplied, but it is usually better to
        supply a window.
    direction : str
        ``'forward'`` (incrementing counter, the usual case) or
        ``'backward'`` (decrementing counter).
    """

    _FORWARD = ('forward', 'increasing', 'up', 'inc')
    _BACKWARD = ('backward', 'decreasing', 'down', 'dec')

    def __init__(self, bits=32, modulus=None, byte_order=None,
                 max_wraps=None, max_step_wraps=None,
                 max_absolute_wraps=None, direction='forward',
                 width=None, bit_width=None, period=None,
                 max_wrap_events=None, max_wrap_count=None, **kwargs):
        if kwargs:
            raise TypeError('unknown wrap model options: {0}'.format(
                ', '.join(sorted(kwargs))))
        if bit_width is not None:
            bits = bit_width
        if width is not None:
            bits = width
        if period is not None:
            modulus = period
        if max_wrap_events is not None:
            max_wraps = max_wrap_events
        if max_wrap_count is not None:
            max_wraps = max_wrap_count
        if modulus is None:
            if bits is None:
                bits = 32
            bits = int(bits)
            if bits <= 0:
                raise ValueError('bits must be positive')
            modulus = 1 << bits
        else:
            modulus = int(modulus)
            if modulus <= 0:
                raise ValueError('modulus must be positive')
            if bits is None:
                bits = int((modulus - 1).bit_length())

        self.bits = int(bits)
        self.modulus = int(modulus)
        self.byte_order = _decode_byteorder(byte_order)
        self.max_wraps = _nonnegative_or_none(max_wraps, 'max_wraps')
        self.max_step_wraps = _nonnegative_or_none(max_step_wraps,
                                                   'max_step_wraps')
        self.max_absolute_wraps = _nonnegative_or_none(
            max_absolute_wraps, 'max_absolute_wraps')

        direction = str(direction).lower()
        if direction in self._FORWARD:
            self.direction = 'forward'
        elif direction in self._BACKWARD:
            self.direction = 'backward'
        else:
            raise ValueError('unknown wrap direction: {0!r}'.format(direction))

    @property
    def period(self):
        """Alias for :attr:`modulus`."""
        return self.modulus

    def contains(self, raw_seconds):
        return 0 <= int(raw_seconds) < self.modulus

    def to_dict(self):
        return {
            'bits': self.bits,
            'modulus': self.modulus,
            'byte_order': self.byte_order,
            'max_wraps': self.max_wraps,
            'max_step_wraps': self.max_step_wraps,
            'max_absolute_wraps': self.max_absolute_wraps,
            'direction': self.direction,
        }

    def __repr__(self):
        return ('WrapModel(bits={0.bits}, modulus={0.modulus}, '
                'direction={0.direction!r})').format(self)


def _nonnegative_or_none(value, name):
    if value is None:
        return None
    value = int(value)
    if value < 0:
        raise ValueError('{0} must be non-negative'.format(name))
    return value


class CaptureWindow(object):
    """Inclusive/exclusive absolute time window supplied by the caller."""

    def __init__(self, start, end=None, end_inclusive=True,
                 resolution=PRECISION_MICROSECOND):
        self.resolution = _coerce_resolution(resolution)
        self.start = None if start is None else _as_decimal(
            start, scale=self.resolution)
        self.end = None if end is None else _as_decimal(
            end, scale=self.resolution)
        self.end_inclusive = bool(end_inclusive)
        if (self.start is not None and self.end is not None and
                self.end < self.start):
            raise ValueError('capture window end precedes start')

    def to_dict(self):
        return {
            'start': None if self.start is None else str(self.start),
            'end': None if self.end is None else str(self.end),
            'end_inclusive': self.end_inclusive,
            'resolution': self.resolution,
        }

    def __repr__(self):
        return 'CaptureWindow({0!r}, {1!r}, end_inclusive={2!r})'.format(
            self.start, self.end, self.end_inclusive)


class Anchor(object):
    """Known absolute time for one packet.

    ``time`` is expressed in seconds unless ``unit='ticks'`` is supplied, in
    which case it is interpreted in units of the capture precision.  Multiple
    anchors for the same packet are intersected.
    """

    def __init__(self, index=None, time=None, tolerance=0, unit='seconds',
                 packet=None):
        if index is None:
            index = packet
        if index is None:
            raise TypeError('anchor index is required')
        if time is None:
            raise TypeError('anchor time is required')
        self.index = int(index)
        self._time = time
        self.tolerance = tolerance
        self.unit = unit

    @property
    def time(self):
        if self.unit == 'ticks':
            raise ValueError('tick anchors need the capture resolution; use '
                             'Anchor.time_in_seconds(scale)')
        return _as_decimal(self._time, unit=self.unit)

    def time_in_seconds(self, scale):
        return _as_decimal(self._time, unit=self.unit, scale=scale)

    def to_dict(self):
        try:
            value = str(self.time)
        except ValueError:
            value = str(self._time)
        return {
            'index': self.index,
            'time': value,
            'tolerance': str(_as_decimal(self.tolerance)),
            'unit': self.unit,
        }

    def __repr__(self):
        return 'Anchor(index={0.index}, time={1!r})'.format(
            self, self._time)


class RawTimestamp(object):
    """One raw timestamp plus the metadata needed to preserve it."""

    def __init__(self, raw_seconds, fraction=0, bit_width=None,
                 byte_order=None, resolution=PRECISION_MICROSECOND,
                 raw_bytes=None):
        self.raw_seconds = int(raw_seconds)
        self.fraction = int(fraction)
        self.bit_width = None if bit_width is None else int(bit_width)
        self.byte_order = _decode_byteorder(byte_order)
        self.resolution = _coerce_resolution(resolution)
        self.raw_bytes = raw_bytes

    @property
    def precision(self):
        if self.resolution == PRECISION_NANOSECOND:
            return 'nanosecond'
        return 'microsecond'

    @property
    def byte_order_bytes(self):
        if self.byte_order is None:
            return None
        return self.byte_order.encode('ascii')

    def to_dict(self):
        raw_bytes = self.raw_bytes
        if isinstance(raw_bytes, bytes):
            try:
                raw_bytes = raw_bytes.hex()
            except AttributeError:  # pragma: no cover - Python 2
                raw_bytes = raw_bytes.encode('hex')
        return {
            'raw_seconds': self.raw_seconds,
            'fraction': self.fraction,
            'bit_width': self.bit_width,
            'byte_order': self.byte_order,
            'resolution': self.resolution,
            'precision': self.precision,
            'raw_bytes': raw_bytes,
        }

    def __repr__(self):
        return ('RawTimestamp(raw_seconds={0.raw_seconds}, fraction={0.fraction}, '
                'resolution={0.resolution})').format(self)


class Constraint(object):
    """One caller-visible constraint used in a conflict explanation."""

    def __init__(self, kind, description, packet=None, data=None, token=None):
        self.kind = kind
        self.description = description
        self.packet = packet
        self.data = data
        self.token = token

    def key(self):
        return (self.kind, self.packet, repr(self.data))

    def to_dict(self):
        result = {'kind': self.kind, 'description': self.description}
        if self.packet is not None:
            result['packet'] = self.packet
        if self.data is not None:
            result['data'] = self.data
        return result

    def __repr__(self):
        return 'Constraint({0!r}, {1!r})'.format(self.kind,
                                                 self.description)


class Conflict(object):
    """A minimal set of constraints that cannot hold simultaneously."""

    def __init__(self, constraints, reason):
        self.constraints = tuple(constraints)
        self.reason = reason
        self.minimal = True

    @property
    def kinds(self):
        return tuple(constraint.kind for constraint in self.constraints)

    @property
    def packets(self):
        return tuple(constraint.packet for constraint in self.constraints
                     if constraint.packet is not None)

    @property
    def minimal_constraints(self):
        return self.constraints

    @property
    def description(self):
        return self.reason

    @property
    def minimal_unsatisfiable_subset(self):
        return self.constraints

    def to_dict(self):
        return {
            'minimal': self.minimal,
            'reason': self.reason,
            'constraints': [constraint.to_dict()
                            for constraint in self.constraints],
        }

    def __repr__(self):
        return 'Conflict({0!r}, reason={1!r})'.format(
            [c.kind for c in self.constraints], self.reason)


class Interpretation(object):
    """One complete, feasible assignment of wrap offsets."""

    def __init__(self, wraps, seconds, fractions, ticks, records, model,
                 scale, order):
        self.wraps = tuple(int(value) for value in wraps)
        self.seconds = tuple(int(value) for value in seconds)
        self.fractions = tuple(int(value) for value in fractions)
        self.ticks = tuple(int(value) for value in ticks)
        self.records = tuple(records)
        self.model = model
        self.resolution = int(scale)
        self.order = tuple(order)

    @property
    def wrap_counts(self):
        """Alias for :attr:`wraps` (per original packet index)."""
        return self.wraps

    @property
    def bit_width(self):
        return self.model.bits

    @property
    def modulus(self):
        return self.model.modulus

    @property
    def source_bit_widths(self):
        return tuple(record.bit_width for record in self.records)

    @property
    def source_bit_width(self):
        values = set(self.source_bit_widths)
        if len(values) == 1:
            return values.pop()
        return None

    @property
    def raw_seconds(self):
        return tuple(record.raw_seconds for record in self.records)

    @property
    def raw_fractions(self):
        return tuple(record.fraction for record in self.records)

    @property
    def byte_orders(self):
        return tuple(record.byte_order for record in self.records)

    @property
    def byte_order(self):
        values = set(self.byte_orders)
        if len(values) == 1:
            return values.pop()
        return None

    @property
    def byte_order_bytes(self):
        if self.byte_order is None:
            return None
        return self.byte_order.encode('ascii')

    @property
    def absolute_wrap_offsets(self):
        return self.wraps

    @property
    def total_wraps(self):
        """Total wrap offset required to place the latest packet.

        This is the largest absolute wrap offset in the assignment (for a
        forward counter, the offset of the final packet).  For a capture that
        starts in wrap epoch zero it is also the number of wrap boundaries
        crossed.  :attr:`wrap_events` counts only boundaries crossed while the
        capture was running; :attr:`sum_wrap_offsets` is the sum over packets.
        """
        if not self.wraps:
            return 0
        return max(self.wraps)

    @property
    def wrap_count(self):
        return self.total_wraps

    @property
    def wraps_required(self):
        return self.total_wraps

    @property
    def sum_wrap_offsets(self):
        return sum(self.wraps)

    @property
    def wrap_events(self):
        """Wrap boundaries crossed between the first and last packet."""
        if not self.wraps:
            return 0
        total = 0
        previous = None
        for index in self.order:
            current = self.wraps[index]
            if previous is not None and current > previous:
                total += current - previous
            previous = current
        return total

    @property
    def relative_wraps(self):
        """Per-packet wrap increments relative to the previous packet."""
        result = [0] * len(self.wraps)
        previous = None
        for index in self.order:
            current = self.wraps[index]
            if previous is None:
                result[index] = 0
            else:
                result[index] = current - previous
            previous = current
        return tuple(result)

    @property
    def wrap_increments(self):
        return self.relative_wraps

    @property
    def first_wrap(self):
        return self.wraps[self.order[0]] if self.wraps else None

    @property
    def last_wrap(self):
        return self.wraps[self.order[-1]] if self.wraps else None

    @property
    def timestamps(self):
        """Absolute times as exact Decimal seconds."""
        result = []
        scale = _decimal.Decimal(self.resolution)
        for seconds, fraction in zip(self.seconds, self.fractions):
            result.append(_decimal.Decimal(seconds) +
                          _decimal.Decimal(fraction) / scale)
        return tuple(result)

    @property
    def times(self):
        return self.timestamps

    @property
    def precision(self):
        if self.resolution == PRECISION_NANOSECOND:
            return 'nanosecond'
        return 'microsecond'

    def to_dict(self):
        packets = []
        timestamps = self.timestamps
        for index, record in enumerate(self.records):
            packets.append({
                'index': index,
                'raw_seconds': record.raw_seconds,
                'fraction': record.fraction,
                'wraps': self.wraps[index],
                'seconds': self.seconds[index],
                'timestamp': str(timestamps[index]),
                'ticks': self.ticks[index],
            })
        return {
            'wraps': list(self.wraps),
            'total_wraps': self.total_wraps,
            'wrap_events': self.wrap_events,
            'relative_wraps': list(self.relative_wraps),
            'sum_wrap_offsets': self.sum_wrap_offsets,
            'first_wrap': self.first_wrap,
            'last_wrap': self.last_wrap,
            'seconds': list(self.seconds),
            'fractions': list(self.fractions),
            'raw_seconds': list(self.raw_seconds),
            'raw_fractions': list(self.raw_fractions),
            'timestamps': [str(value) for value in self.timestamps],
            'ticks': list(self.ticks),
            'bit_width': self.model.bits,
            'source_bit_widths': list(self.source_bit_widths),
            'modulus': self.model.modulus,
            'direction': self.model.direction,
            'byte_orders': list(self.byte_orders),
            'precision': self.precision,
            'resolution': self.resolution,
            'order': list(self.order),
            'packets': packets,
        }

    def __repr__(self):
        return 'Interpretation(wraps={0!r}, total_wraps={1})'.format(
            self.wraps, self.total_wraps)

    def as_dict(self):
        return self.to_dict()


class InterpretationResult(object):
    """All feasible interpretations, or a minimal conflict explanation."""

    def __init__(self, interpretations, conflicts, records, model, window,
                 order, scale):
        self.interpretations = list(interpretations)
        self.conflicts = list(conflicts)
        self.records = tuple(records)
        self.model = model
        self.window = window
        self.order = tuple(order)
        self.resolution = int(scale)

    @property
    def consistent(self):
        return not self.conflicts and bool(self.interpretations)

    @property
    def ok(self):
        return self.consistent

    @property
    def ambiguous(self):
        return len(self.interpretations) > 1

    @property
    def feasible(self):
        return bool(self.interpretations)

    @property
    def status(self):
        if self.conflicts or not self.interpretations:
            return 'inconsistent'
        if len(self.interpretations) > 1:
            return 'ambiguous'
        return 'consistent'

    @property
    def minimal_constraints(self):
        """Minimal conflicting constraints, flattened for convenience."""
        if not self.conflicts:
            return ()
        return self.conflicts[0].constraints

    @property
    def minimal_unsatisfiable_subset(self):
        return self.minimal_constraints

    @property
    def conflicts_as_dicts(self):
        return [conflict.to_dict() for conflict in self.conflicts]

    def as_dict(self):
        return self.to_dict()

    def require_unique(self):
        if self.conflicts:
            raise InconsistentTimeModel(self)
        if len(self.interpretations) != 1:
            raise TimeInterpretationError(
                'expected one interpretation, found {0}'.format(
                    len(self.interpretations)))
        return self.interpretations[0]

    def raise_if_conflicted(self):
        if self.conflicts:
            raise InconsistentTimeModel(self)
        return self

    def __iter__(self):
        return iter(self.interpretations)

    def __len__(self):
        return len(self.interpretations)

    def __getitem__(self, index):
        return self.interpretations[index]

    def to_dict(self):
        return {
            'consistent': self.consistent,
            'ambiguous': self.ambiguous,
            'status': self.status,
            'interpretations': [value.to_dict()
                                for value in self.interpretations],
            'conflicts': [value.to_dict() for value in self.conflicts],
            'model': self.model.to_dict(),
            'window': None if self.window is None else self.window.to_dict(),
            'resolution': self.resolution,
            'raw': [record.to_dict() for record in self.records],
        }

    def __repr__(self):
        return ('InterpretationResult(interpretations={0}, '
                'conflicts={1})').format(len(self.interpretations),
                                         len(self.conflicts))


def _coerce_model(model):
    if model is None:
        return WrapModel()
    if isinstance(model, WrapModel):
        return model
    if isinstance(model, dict):
        return WrapModel(**model)
    if isinstance(model, int):
        if model > 128:
            return WrapModel(modulus=model)
        return WrapModel(bits=model)
    raise TypeError('wrap must be a WrapModel, dict, int, or None')


def _coerce_window(window, scale=None):
    if window is None:
        return None
    if isinstance(window, CaptureWindow):
        return window
    if isinstance(window, dict):
        data = dict(window)
        if 'resolution' not in data and scale is not None:
            data['resolution'] = scale
        return CaptureWindow(**data)
    if isinstance(window, (tuple, list)):
        if len(window) == 2:
            return CaptureWindow(window[0], window[1],
                                 resolution=scale or PRECISION_MICROSECOND)
        if len(window) == 3:
            return CaptureWindow(window[0], window[1], window[2],
                                 resolution=scale or PRECISION_MICROSECOND)
    raise TypeError('window must be a CaptureWindow, (start, end), or dict')


def _coerce_anchor(value, index=None, unit='seconds'):
    if isinstance(value, Anchor):
        return value
    if isinstance(value, dict):
        data = dict(value)
        if 'index' not in data and index is not None:
            data['index'] = index
        return Anchor(**data)
    if index is None:
        raise TypeError('anchor index is required')
    if isinstance(value, (tuple, list)):
        if len(value) == 1:
            return Anchor(index, value[0], unit=unit)
        if len(value) == 2:
            return Anchor(index, value[0], tolerance=value[1], unit=unit)
    return Anchor(index, value, unit=unit)


def _normalise_anchors(anchors, count, scale, unit='seconds'):
    if anchors is None:
        return []
    normalised = []
    if isinstance(anchors, dict):
        items = anchors.items()
    elif isinstance(anchors, Anchor):
        items = [(anchors.index, anchors)]
    else:
        items = []
        for entry in anchors:
            if isinstance(entry, Anchor):
                items.append((entry.index, entry))
            elif isinstance(entry, (tuple, list)):
                if len(entry) < 2:
                    raise TypeError('anchor tuples need (index, time[, tol])')
                index = int(entry[0])
                if len(entry) >= 3:
                    items.append((index, Anchor(index, entry[1], entry[2],
                                                unit=unit)))
                else:
                    items.append((index, Anchor(index, entry[1], unit=unit)))
            else:
                raise TypeError('unsupported anchor entry: {0!r}'.format(entry))

    for index, value in items:
        index = int(index)
        if index < 0 or index >= count:
            raise IndexError('anchor packet index out of range: {0}'.format(index))
        anchor = _coerce_anchor(value, index=index, unit=unit)
        if anchor.unit == 'ticks':
            anchor = Anchor(
                anchor.index,
                _as_decimal(anchor._time, unit='ticks', scale=scale),
                _as_decimal(anchor.tolerance, unit='ticks', scale=scale),
                unit='seconds')
        normalised.append(anchor)
    return normalised


def _anchors_by_index(anchors):
    result = {}
    for anchor in anchors:
        result.setdefault(anchor.index, []).append(anchor)
    return result


def _anchor_bounds(anchor, scale):
    """Return an inclusive [lo, hi] tick interval for an anchor."""
    tolerance = _as_decimal(anchor.tolerance)
    if tolerance < 0:
        raise ValueError('anchor tolerance must be non-negative')
    centre = _as_decimal(anchor._time, unit=anchor.unit, scale=scale)
    low = centre - tolerance
    high = centre + tolerance
    scale_dec = _decimal.Decimal(scale)
    low_ticks = int((low * scale_dec).to_integral_value(
        rounding=_decimal.ROUND_CEILING))
    high_ticks = int((high * scale_dec).to_integral_value(
        rounding=_decimal.ROUND_FLOOR))
    return low_ticks, high_ticks


def _window_bounds(window, scale):
    if window is None:
        return None
    scale_dec = _decimal.Decimal(scale)
    low = None
    high = None
    if window.start is not None:
        low = int((window.start * scale_dec).to_integral_value(
            rounding=_decimal.ROUND_CEILING))
    if window.end is not None:
        if window.end_inclusive:
            high = int((window.end * scale_dec).to_integral_value(
                rounding=_decimal.ROUND_FLOOR))
        else:
            high = int((window.end * scale_dec).to_integral_value(
                rounding=_decimal.ROUND_CEILING)) - 1
    return (low, high)


def _record_from_packet(packet):
    try:
        header = packet.header[0]
        ns_resolution = bool(header.ns_resolution)
        byte_order = _decode_byteorder(header.byteorder)
    except (AttributeError, TypeError, IndexError):
        ns_resolution = False
        byte_order = None

    resolution = _NANOSECOND if ns_resolution else _MICROSECOND
    raw_seconds = int(packet.timestamp)
    fraction = int(packet.timestamp_us)
    raw_bytes = None
    if byte_order is not None:
        try:
            import struct
            prefix = '<' if byte_order == 'little' else '>'
            raw_bytes = struct.pack(prefix + 'I', raw_seconds & 0xffffffff)
        except Exception:
            raw_bytes = None
    return RawTimestamp(raw_seconds, fraction, bit_width=32,
                        byte_order=byte_order, resolution=resolution,
                        raw_bytes=raw_bytes)


def _records_from_savefile(savefile):
    if not hasattr(savefile, 'packets') or not hasattr(savefile, 'header'):
        raise TypeError('expected a pcap_savefile instance')
    packets = savefile.packets
    if not isinstance(packets, list):
        packets = list(packets)
        try:
            savefile.packets = packets
        except Exception:
            pass
    return [_record_from_packet(packet) for packet in packets]


def _coerce_records(source, fractions=None, byte_order=None,
                    resolution=None, bit_width=None):
    if hasattr(source, 'packets') and hasattr(source, 'header'):
        records = _records_from_savefile(source)
    elif hasattr(source, 'read'):
        from pcapfile import savefile
        records = _records_from_savefile(savefile.load_savefile(source))
    else:
        values = list(source)
        records = []
        if fractions is None:
            fractions = [0] * len(values)
        else:
            fractions = list(fractions)
            if len(fractions) != len(values):
                raise ValueError('fractions and timestamps differ in length')

        for index, value in enumerate(values):
            if isinstance(value, RawTimestamp):
                record = value
            elif hasattr(value, 'timestamp') and hasattr(value, 'header'):
                record = _record_from_packet(value)
            elif isinstance(value, (bytes, bytearray)):
                width = bit_width or (len(value) * 8)
                order = _decode_byteorder(byte_order) or 'little'
                record = RawTimestamp(
                    _int_from_bytes(value, order), fractions[index],
                    bit_width=width, byte_order=order,
                    resolution=resolution or _MICROSECOND,
                    raw_bytes=bytes(bytearray(value)))
            elif isinstance(value, (tuple, list)):
                if len(value) < 1:
                    raise ValueError('empty timestamp tuple')
                if isinstance(value[0], (bytes, bytearray)):
                    width = bit_width or (len(value[0]) * 8)
                    order = _decode_byteorder(byte_order) or 'little'
                    fraction = (value[1] if len(value) > 1
                                else fractions[index])
                    record = RawTimestamp(
                        _int_from_bytes(value[0], order), fraction,
                        bit_width=width, byte_order=order,
                        resolution=resolution or _MICROSECOND,
                        raw_bytes=bytes(bytearray(value[0])))
                else:
                    fraction = (value[1] if len(value) > 1
                                else fractions[index])
                    raw_bytes = value[2] if len(value) > 2 else None
                    record = RawTimestamp(value[0], fraction,
                                          bit_width=bit_width,
                                          byte_order=byte_order,
                                          resolution=resolution or _MICROSECOND,
                                          raw_bytes=raw_bytes)
            else:
                record = RawTimestamp(value, fractions[index],
                                      bit_width=bit_width,
                                      byte_order=byte_order,
                                      resolution=resolution or _MICROSECOND)
            records.append(record)

    if not records:
        raise ValueError('at least one timestamp is required')

    if resolution is not None:
        resolution = _coerce_resolution(resolution)
        records = [_replace_record(record, resolution=resolution)
                   for record in records]
    if byte_order is not None:
        byte_order = _decode_byteorder(byte_order)
        records = [_replace_record(record, byte_order=byte_order)
                   for record in records]
    if bit_width is not None:
        bit_width = int(bit_width)
        records = [_replace_record(record, bit_width=bit_width)
                   for record in records]

    scales = set(record.resolution for record in records)
    if len(scales) != 1:
        raise ValueError('all timestamps must share one precision')
    return records


def _replace_record(record, **changes):
    values = {
        'raw_seconds': record.raw_seconds,
        'fraction': record.fraction,
        'bit_width': record.bit_width,
        'byte_order': record.byte_order,
        'resolution': record.resolution,
        'raw_bytes': record.raw_bytes,
    }
    values.update(changes)
    return RawTimestamp(**values)


def _k_range_for_bounds(model, record, low_ticks, high_ticks, scale):
    """Intersect wrap offsets with an inclusive tick interval."""
    if low_ticks is None and high_ticks is None:
        return (None, None)
    base = (record.raw_seconds if model.direction == 'forward'
            else -record.raw_seconds)
    step = model.modulus * scale
    offset = base * scale + record.fraction
    low = None if low_ticks is None else _ceil_div(low_ticks - offset, step)
    high = None if high_ticks is None else _floor_div(high_ticks - offset,
                                                       step)
    return (low, high)


def _intersect(low_a, high_a, low_b, high_b):
    lows = [value for value in (low_a, low_b) if value is not None]
    highs = [value for value in (high_a, high_b) if value is not None]
    low = max(lows) if lows else None
    high = min(highs) if highs else None
    return low, high


def _candidate_ks(record, model, window_bounds, anchor_bounds,
                  extra_bounds=None, max_candidates=None,
                  apply_wrap_limit=True):
    low = 0 if model.direction == 'forward' else None
    high = None
    if apply_wrap_limit and model.max_absolute_wraps is not None:
        high = model.max_absolute_wraps

    if window_bounds is not None:
        low, high = _intersect(
            low, high,
            *_k_range_for_bounds(model, record, window_bounds[0],
                                 window_bounds[1],
                                 record.resolution))

    for bounds in anchor_bounds:
        low, high = _intersect(
            low, high,
            *_k_range_for_bounds(model, record, bounds[0], bounds[1],
                                 record.resolution))

    if extra_bounds is not None:
        low, high = _intersect(low, high, extra_bounds[0], extra_bounds[1])

    if low is not None and high is not None and low > high:
        return []

    if low is None and high is None:
        return None

    if low is None:
        low = high - (max_candidates or 4096)
    if high is None:
        high = low + (max_candidates or 4096)

    count = high - low + 1
    if max_candidates is not None and count > max_candidates:
        raise UnboundedTimeModel(
            'timestamp range needs {0} wrap candidates; supply a tighter '
            'window or increase max_candidates'.format(count))
    return list(range(low, high + 1))


def _candidate_for_k(record, model, k):
    base = (record.raw_seconds if model.direction == 'forward'
            else -record.raw_seconds)
    seconds = base + k * model.modulus
    ticks = seconds * record.resolution + record.fraction
    return k, ticks, seconds


def _normalise_order(order, count):
    if order is False or order is None and count == 0:
        return None
    if order is None:
        order = list(range(count))
    order = tuple(int(index) for index in order)
    if sorted(order) != list(range(count)):
        raise ValueError('order must be a permutation of packet indices')
    return order


def _paths(records, model, order, window_bounds, anchors_by_index,
           active_anchor_ids, strict=False, extra_bounds=None,
           apply_wrap_limit=True, limit=None, max_candidates=None,
           enforce_order=True):
    """Return compatible wrap assignments.

    ``limit=1`` is used by the satisfiability checker; otherwise all paths are
    reconstructed, up to ``limit`` (None means no explicit limit).
    """
    count = len(records)
    candidate_sets = {}
    for index, record in enumerate(records):
        bounds = []
        for anchor in anchors_by_index.get(index, []):
            identifier = id(anchor)
            if active_anchor_ids is None or identifier in active_anchor_ids:
                bounds.append(_anchor_bounds(anchor, record.resolution))
        candidates = _candidate_ks(
            record, model, window_bounds, bounds,
            extra_bounds=extra_bounds, max_candidates=max_candidates,
            apply_wrap_limit=apply_wrap_limit)
        if candidates is None:
            return None
        candidate_sets[index] = [
            _candidate_for_k(record, model, k) for k in candidates]
        if not candidate_sets[index]:
            return []

    if not enforce_order:
        assignments = []
        if limit == 1:
            wraps = [candidate_sets[index][0][0] for index in range(count)]
            seconds = [candidate_sets[index][0][2] for index in range(count)]
            ticks = [candidate_sets[index][0][1] for index in range(count)]
            assignments.append((wraps, seconds, ticks))
            return assignments
        combinations = [[]]
        for index in range(count):
            combinations = [prefix + [candidate]
                            for prefix in combinations
                            for candidate in candidate_sets[index]]
            if limit is not None and len(combinations) > limit:
                raise UnboundedTimeModel(
                    'independent packet timestamps produce more than {0} '
                    'interpretations'.format(limit))
        for combination in combinations:
            wraps = [item[0] for item in combination]
            ticks = [item[1] for item in combination]
            seconds = [item[2] for item in combination]
            assignments.append((wraps, seconds, ticks))
        return assignments

    if order is None:
        order = tuple(range(count))

    layers = []
    previous_states = None
    for position, index in enumerate(order):
        states = []
        for k, ticks, seconds in sorted(candidate_sets[index],
                                        key=lambda item: (item[1], item[0])):
            predecessors = []
            if previous_states is None:
                predecessors = [None]
            else:
                for previous_index, previous in enumerate(previous_states):
                    if strict:
                        ordered = previous['ticks'] < ticks
                        if not ordered:
                            break
                    else:
                        ordered = previous['ticks'] <= ticks
                        if not ordered:
                            break
                    if k < previous['k']:
                        continue
                    if (apply_wrap_limit and
                            model.max_step_wraps is not None and
                            k - previous['k'] > model.max_step_wraps):
                        continue
                    predecessors.append(previous_index)
                    if (limit == 1 and
                            not (apply_wrap_limit and
                                 model.max_wraps is not None)):
                        break
            if predecessors:
                states.append({'k': k, 'ticks': ticks, 'seconds': seconds,
                               'previous': predecessors})
        if not states:
            return []
        layers.append(states)
        previous_states = states

    if previous_states is None:
        return []

    assignments = []
    total = [0]

    def backtrack(position, state_index, suffix):
        if limit is not None and total[0] >= limit:
            return
        state = layers[position][state_index]
        path = [state] + suffix
        if position == 0:
            wraps = [0] * count
            seconds = [0] * count
            ticks = [0] * count
            for offset, packet_index in enumerate(order):
                wraps[packet_index] = path[offset]['k']
                seconds[packet_index] = path[offset]['seconds']
                ticks[packet_index] = path[offset]['ticks']
            assignment = (wraps, seconds, ticks)
            if apply_wrap_limit:
                events = 0
                previous_k = None
                for offset in range(len(path)):
                    current_k = path[offset]['k']
                    if previous_k is not None and current_k > previous_k:
                        events += current_k - previous_k
                    previous_k = current_k
                if model.max_wraps is not None and events > model.max_wraps:
                    return
            assignments.append(assignment)
            total[0] += 1
            return
        for parent in state['previous']:
            if parent is not None:
                backtrack(position - 1, parent, path)
                if limit is not None and total[0] >= limit:
                    return

    for state_index in range(len(layers[-1])):
        backtrack(len(layers) - 1, state_index, [])
        if limit is not None and total[0] >= limit:
            break
    return assignments


def _is_satisfiable(records, model, order, window, anchors_by_index,
                    active_anchor_ids, apply_wrap_limit, strict,
                    scale, max_candidates):
    window_bounds = window
    extra_bounds = None
    if window is None:
        anchor_ks = []
        for index, anchor_list in anchors_by_index.items():
            for anchor in anchor_list:
                if active_anchor_ids is None or id(anchor) in active_anchor_ids:
                    low, high = _k_range_for_bounds(
                        model, records[index], *_anchor_bounds(anchor, scale),
                        scale=scale)
                    if low is not None:
                        anchor_ks.append(low)
                    if high is not None:
                        anchor_ks.append(high)
        margin = len(records) + 2
        if anchor_ks:
            extra_bounds = (min(anchor_ks) - margin, max(anchor_ks) + margin)
        else:
            absolute_limit = (model.max_absolute_wraps
                              if apply_wrap_limit and
                              model.max_absolute_wraps is not None else 0)
            extra_bounds = (0, max(margin, absolute_limit))
        if apply_wrap_limit and model.max_absolute_wraps is not None:
            extra_bounds = _intersect(extra_bounds[0], extra_bounds[1],
                                      0, model.max_absolute_wraps)

    paths = _paths(records, model, order, window_bounds, anchors_by_index,
                   active_anchor_ids, strict=strict,
                   extra_bounds=extra_bounds,
                   apply_wrap_limit=apply_wrap_limit, limit=1,
                   max_candidates=max_candidates,
                   enforce_order=order is not None)
    return paths is not None and len(paths) > 0


def _constraint_list(window, order, anchors, model):
    constraints = []
    if window is not None:
        constraints.append(Constraint(
            'window', 'capture window {0}'.format(window),
            data=window.to_dict()))
    if order is not None:
        constraints.append(Constraint(
            'order', 'packet order {0} is non-decreasing'.format(list(order)),
            data=list(order)))
    if (model.max_wraps is not None or
            model.max_step_wraps is not None or
            model.max_absolute_wraps is not None):
        constraints.append(Constraint(
            'wrap_limit',
            'wrap limit max_wraps={0}, max_step_wraps={1}, '
            'max_absolute_wraps={2}'.format(model.max_wraps,
                                            model.max_step_wraps,
                                            model.max_absolute_wraps),
            data=model.to_dict()))
    for anchor in anchors:
        constraints.append(Constraint(
            'anchor',
            'packet {0} anchored at {1}'.format(anchor.index, anchor.time),
            packet=anchor.index, data=anchor.to_dict(), token=anchor))
    return constraints


def _minimal_core(constraints, satisfies):
    """Deletion-based minimal unsatisfiable subset."""
    core = list(constraints)
    position = 0
    while position < len(core):
        trial = core[:position] + core[position + 1:]
        if not satisfies(trial):
            core = trial
        else:
            position += 1
    return core


def _conflict_reason(core):
    descriptions = [constraint.description for constraint in core]
    return 'cannot satisfy all of: ' + '; '.join(descriptions)


def _interpret_records(records, model, window, order, anchors,
                       strict=False, max_interpretations=None,
                       max_candidates=100000, raise_on_conflict=False):
    count = len(records)
    scale = records[0].resolution
    records = [_replace_record(record,
                               bit_width=(record.bit_width
                                          if record.bit_width is not None
                                          else model.bits))
               for record in records]
    order = _normalise_order(order, count)
    anchors = _normalise_anchors(anchors, count, scale)
    anchors_by_index = _anchors_by_index(anchors)

    invalid_model = [record.raw_seconds for record in records
                     if not model.contains(record.raw_seconds)]
    if invalid_model:
        constraint = Constraint(
            'model',
            'raw second counter {0} does not fit {1}-bit modulus {2}'.format(
                invalid_model[0], model.bits, model.modulus),
            data=model.to_dict())
        conflict = Conflict([constraint], _conflict_reason([constraint]))
        result = InterpretationResult([], [conflict], records, model, window,
                                      order or tuple(range(count)), scale)
        if raise_on_conflict:
            raise InconsistentTimeModel(result)
        return result

    if model.byte_order is not None:
        mismatched = [index for index, record in enumerate(records)
                      if record.byte_order is not None and
                      record.byte_order != model.byte_order]
        if mismatched:
            constraint = Constraint(
                'byte_order',
                'packet {0} has byte order {1}, not the model byte order '
                '{2}'.format(mismatched[0],
                             records[mismatched[0]].byte_order,
                             model.byte_order),
                packet=mismatched[0], data=model.to_dict())
            conflict = Conflict([constraint], _conflict_reason([constraint]))
            result = InterpretationResult([], [conflict], records, model,
                                          window, order or tuple(range(count)),
                                          scale)
            if raise_on_conflict:
                raise InconsistentTimeModel(result)
            return result

    if window is not None:
        window_bounds = _window_bounds(window, scale)
    else:
        window_bounds = None

    every_packet_anchored = all(index in anchors_by_index for index in
                                range(count))
    window_finite = (window is not None and window.start is not None and
                     window.end is not None)
    finite = (window_finite or every_packet_anchored or
              model.max_absolute_wraps is not None)
    if not finite:
        raise UnboundedTimeModel(
            'no capture window, anchors for every packet, or '
            'max_absolute_wraps were supplied; refusing to guess an era')

    assignments = _paths(records, model, order, window_bounds,
                         anchors_by_index, None, strict=strict,
                         apply_wrap_limit=True,
                         limit=max_interpretations,
                         max_candidates=max_candidates,
                         enforce_order=order is not None)
    if assignments is None:
        raise UnboundedTimeModel(
            'the supplied constraints still allow infinitely many wraps')

    interpretations = []
    for wraps, seconds, ticks in assignments:
        interpretations.append(Interpretation(
            wraps, seconds, [record.fraction for record in records], ticks,
            records, model, scale, order or tuple(range(count))))

    conflicts = []
    if not interpretations:
        constraints = _constraint_list(window, order, anchors, model)

        def satisfies(subset):
            kinds = [constraint.kind for constraint in subset]
            active_window = window_bounds if 'window' in kinds else None
            active_order = order if 'order' in kinds else None
            active_wrap_limit = 'wrap_limit' in kinds
            active_ids = set(id(constraint.token)
                             for constraint in subset
                             if constraint.kind == 'anchor')
            return _is_satisfiable(
                records, model, active_order, active_window,
                anchors_by_index, active_ids, active_wrap_limit, strict,
                scale, max_candidates)

        if not satisfies(constraints):
            core = _minimal_core(constraints, satisfies)
            conflicts.append(Conflict(core, _conflict_reason(core)))
        else:
            conflicts.append(Conflict(
                constraints,
                'constraints are individually feasible but produced no '
                'complete assignment'))

    result = InterpretationResult(interpretations, conflicts, records, model,
                                  window, order or tuple(range(count)), scale)
    if raise_on_conflict and conflicts:
        raise InconsistentTimeModel(result)
    return result


def interpret_timestamps(raw_seconds, window=None, wrap=None, fractions=None,
                         order=None, anchors=None, byte_order=None,
                         resolution=None, bit_width=None,
                         max_interpretations=None, max_candidates=100000,
                         strict=False, raise_on_conflict=False,
                         anchor_unit='seconds', wrap_model=None,
                         capture_window=None, packet_order=None,
                         modulus=None, bits=None, start_time=None,
                         end_time=None):
    """Interpret raw second counters under caller-supplied constraints.

    ``raw_seconds`` may be a sequence of integers, ``RawTimestamp`` objects,
    ``pcap_packet`` objects, or a ``pcap_savefile``.
    """
    if wrap is None and wrap_model is not None:
        wrap = wrap_model
    if wrap is None and (modulus is not None or bits is not None):
        wrap = WrapModel(bits=bits if bits is not None else 32,
                         modulus=modulus)
    if window is None and capture_window is not None:
        window = capture_window
    if window is None and start_time is not None:
        window = (start_time, end_time)
    if order is None and packet_order is not None:
        order = packet_order

    records = _coerce_records(raw_seconds, fractions=fractions,
                              byte_order=byte_order,
                              resolution=resolution,
                              bit_width=bit_width)
    model = _coerce_model(wrap)
    if model.bits is None:
        model.bits = records[0].bit_width or model.bits
    window = _coerce_window(window, records[0].resolution)
    if anchors is not None:
        anchors = _normalise_anchors(anchors, len(records), records[0].resolution,
                                     unit=anchor_unit)
    return _interpret_records(records, model, window, order, anchors,
                              strict=strict,
                              max_interpretations=max_interpretations,
                              max_candidates=max_candidates,
                              raise_on_conflict=raise_on_conflict)


def interpret_savefile(savefile, window=None, wrap=None, order=None,
                       anchors=None, **kwargs):
    """Interpret a ``pcap_savefile`` (or path/file object) in one call."""
    if not (hasattr(savefile, 'packets') and hasattr(savefile, 'header')):
        from pcapfile import savefile as _savefile
        layers = kwargs.pop('layers', 0)
        kwargs.pop('lazy', False)
        if hasattr(savefile, 'read'):
            savefile = _savefile.load_savefile(savefile, layers=layers)
        else:
            with open(savefile, 'rb') as handle:
                savefile = _savefile.load_savefile(handle, layers=layers)
    records = _records_from_savefile(savefile)
    return interpret_timestamps(records, window=window, wrap=wrap,
                                order=order, anchors=anchors, **kwargs)


class TimeInterpreter(object):
    """Reusable interpretation configuration."""

    def __init__(self, wrap=None, window=None, order=None, anchors=None,
                 **defaults):
        self.wrap = wrap
        self.window = window
        self.order = order
        self.anchors = anchors
        self.defaults = defaults

    def interpret(self, source, **overrides):
        options = dict(self.defaults)
        options.update(overrides)
        if 'wrap' not in options and self.wrap is not None:
            options['wrap'] = self.wrap
        if 'window' not in options and self.window is not None:
            options['window'] = self.window
        if 'order' not in options and self.order is not None:
            options['order'] = self.order
        if 'anchors' not in options and self.anchors is not None:
            options['anchors'] = self.anchors
        if hasattr(source, 'packets') and hasattr(source, 'header'):
            return interpret_savefile(source, **options)
        return interpret_timestamps(source, **options)

    __call__ = interpret


TimestampInterpreter = TimeInterpreter
WrapSpec = WrapModel
TimeWindow = CaptureWindow
TimeInterpretation = Interpretation
TimeInterpretationResult = InterpretationResult
interpret = interpret_timestamps
interpret_packets = interpret_timestamps
interpret_time = interpret_timestamps
unwrap_timestamps = interpret_timestamps
unwrap = interpret_timestamps
resolve_wraps = interpret_timestamps
resolve = interpret_timestamps


__all__ = [
    'Anchor', 'CaptureWindow', 'Conflict', 'Constraint', 'Interpretation',
    'InterpretationResult', 'RawTimestamp', 'TimeInterpretation',
    'TimeInterpretationError', 'TimeInterpretationResult', 'TimeInterpreter',
    'TimeWindow', 'TimestampInterpreter', 'UnboundedTimeModel',
    'WrapModel', 'WrapSpec', 'InconsistentTimeModel', 'interpret',
    'interpret_packets', 'interpret_savefile', 'interpret_time',
    'interpret_timestamps', 'resolve', 'resolve_wraps', 'unwrap',
    'unwrap_timestamps',
]
