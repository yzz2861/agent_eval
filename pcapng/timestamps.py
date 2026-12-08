import heapq
from fractions import Fraction
from sys import getsizeof

from pcapng._compat import namedtuple


def raw_timestamp_tick(block):
    return (block.timestamp_high << 32) | block.timestamp_low


def timestamp_resolution_info(interface):
    value = interface.options.get("if_tsresol")
    if "if_tsresol" not in interface.options:
        base = 10
        exponent = 6
        known = True
    else:
        known = len(value) == 1
        if known:
            base = 2 if (value[0] & 0x80) else 10
            exponent = value[0] & 0x7F
        else:
            base = 10
            exponent = 6

    if base == 2:
        numerator = 1
        denominator = 1 << exponent
        multiplier = Fraction(numerator, denominator)
    else:
        numerator = 1
        denominator = 10 ** exponent
        multiplier = Fraction(numerator, denominator)

    return TimestampResolution(
        base=base if known else None,
        exponent=exponent if known else None,
        numerator=numerator if known else None,
        denominator=denominator if known else None,
        multiplier=multiplier if known else None,
        known=known,
    )


def timestamp_offset(interface):
    if "if_tsoffset" not in interface.options:
        return 0
    value = interface.options["if_tsoffset"]
    if value is None:
        return None
    return value


def timestamp_sample(block, sequence=None):
    interface = block.interface
    resolution = timestamp_resolution_info(interface)
    offset = timestamp_offset(interface)
    tick = raw_timestamp_tick(block)

    if resolution.known and offset is not None:
        value = Fraction(
            tick * resolution.numerator,
            resolution.denominator,
        ) + offset
        known = True
    else:
        value = None
        known = False

    return TimestampSample(
        tick=tick,
        interface_id=block.interface_id,
        resolution_base=resolution.base,
        resolution_exponent=resolution.exponent,
        resolution_numerator=resolution.numerator,
        resolution_denominator=resolution.denominator,
        offset=offset,
        value_numerator=value.numerator if known else None,
        value_denominator=value.denominator if known else None,
        known=known,
        sequence=sequence,
    )


class TimestampOrderTable(object):
    """Stable, single-pass table for nearby timestamp reordering."""

    __slots__ = [
        "pending",
        "unknown",
        "tolerance",
        "sequence",
        "_size",
        "_latest",
        "_last_flushed",
    ]

    def __init__(self, tolerance=0):
        self.pending = []
        self.unknown = []
        self.tolerance = tolerance
        self.sequence = 0
        self._size = getsizeof(self.pending) + getsizeof(self.unknown)
        self._latest = None
        self._last_flushed = None

    def __iter__(self):
        for heap_entry in sorted(self.pending):
            yield heap_entry[2], heap_entry[3]
        for sample, block in self.unknown:
            yield sample, block

    @property
    def memory_size(self):
        return self._size

    def add_sample(self, sample):
        sample = sample._replace(sequence=self.sequence)
        self.sequence += 1
        return self._add(sample, None)

    def add_block(self, block):
        from pcapng.blocks import BlockWithTimestampMixin

        if not isinstance(block, BlockWithTimestampMixin):
            raise TypeError("block does not contain a timestamp")
        sample = timestamp_sample(block, self.sequence)
        sample = sample._replace(sequence=self.sequence)
        self.sequence += 1
        return self._add(sample, block)

    def flush(self):
        entries = [
            (heap_entry[2], heap_entry[3]) for heap_entry in sorted(self.pending)
        ]
        entries.extend(self.unknown)
        self.pending = []
        self.unknown = []
        self._size = getsizeof(self.pending) + getsizeof(self.unknown)
        self._latest = None
        self._last_flushed = None
        return entries

    def _add(self, sample, block):
        if not sample.known:
            entry = (sample, block)
            self.unknown.append(entry)
            self._size += getsizeof(entry) + getsizeof(sample)
            return []

        entry = (
            HeapTimestamp(sample, sample.sequence),
            sample.sequence,
            sample,
            block,
        )
        heapq.heappush(self.pending, entry)
        self._size += (
            getsizeof(entry)
            + getsizeof(entry[0])
            + getsizeof(sample)
        )

        previous_latest = self._latest
        current_key = self._key(sample)
        if self._latest is None or not self._key_less_or_equal(
            current_key, self._latest
        ):
            self._latest = current_key
            if previous_latest is not None:
                self._last_flushed = previous_latest

        return self._flush_ready()

    def _flush_ready(self):
        if self._latest is None or not self.pending:
            return []
        if self._last_flushed is None:
            return []
        if not self._ready_to_flush(self.pending[0][2]):
            return []

        ready = []
        while self.pending and self._ready_to_flush(self.pending[0][2]):
            _, _, sample, block = heapq.heappop(self.pending)
            ready.append((sample, block))
            self._last_flushed = self._key(sample)
        self._size = getsizeof(self.pending) + getsizeof(self.unknown)
        for heap_entry in self.pending:
            self._size += (
                getsizeof(heap_entry)
                + getsizeof(heap_entry[0])
                + getsizeof(heap_entry[2])
            )
        for entry in self.unknown:
            self._size += getsizeof(entry) + getsizeof(entry[0])
        return ready

    def _ready_to_flush(self, sample):
        value = self._key(sample)
        if self.tolerance:
            if self._last_flushed is not None and self._key_less_or_equal(
                value, self._last_flushed
            ):
                return False
            return Fraction(value[0], value[1]) + self.tolerance <= Fraction(
                self._latest[0], self._latest[1]
            )
        return self._strictly_less(value, self._latest)

    @staticmethod
    def _key(sample):
        return sample.value_numerator, sample.value_denominator

    @staticmethod
    def _key_less_or_equal(left, right):
        return left[0] * right[1] <= right[0] * left[1]

    @staticmethod
    def _strictly_less(left_sample_or_key, right_key):
        if isinstance(left_sample_or_key, TimestampSample):
            left = (
                left_sample_or_key.value_numerator,
                left_sample_or_key.value_denominator,
            )
        else:
            left = left_sample_or_key
        return left[0] * right_key[1] < right_key[0] * left[1]


def iter_timestamp_samples(scanner_or_stream):
    from pcapng.blocks import BlockWithTimestampMixin
    from pcapng.scanner import FileScanner

    scanner = (
        scanner_or_stream
        if isinstance(scanner_or_stream, FileScanner)
        else FileScanner(scanner_or_stream)
    )
    for block in scanner:
        if isinstance(block, BlockWithTimestampMixin):
            yield timestamp_sample(block)


def iter_timestamped_blocks(scanner_or_stream):
    from pcapng.blocks import BlockWithTimestampMixin
    from pcapng.scanner import FileScanner

    scanner = (
        scanner_or_stream
        if isinstance(scanner_or_stream, FileScanner)
        else FileScanner(scanner_or_stream)
    )
    for block in scanner:
        if isinstance(block, BlockWithTimestampMixin):
            yield block, timestamp_sample(block)


TimestampResolution = namedtuple(
    "TimestampResolution",
    [
        "base",
        "exponent",
        "numerator",
        "denominator",
        "multiplier",
        "known",
    ],
)

TimestampSample = namedtuple(
    "TimestampSample",
    [
        "tick",
        "interface_id",
        "resolution_base",
        "resolution_exponent",
        "resolution_numerator",
        "resolution_denominator",
        "offset",
        "value_numerator",
        "value_denominator",
        "known",
        "sequence",
    ],
)


class HeapTimestamp(object):
    __slots__ = ["numerator", "denominator", "sequence"]

    def __init__(self, sample, sequence):
        self.numerator = sample.value_numerator
        self.denominator = sample.value_denominator
        self.sequence = sequence

    def __lt__(self, other):
        left = self.numerator * other.denominator
        right = other.numerator * self.denominator
        if left != right:
            return left < right
        return self.sequence < other.sequence
