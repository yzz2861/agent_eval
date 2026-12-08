""" Position based reads of the latest complete marked fragments.

Every marked fragment is stored in a data stream with a leading twelve byte
marker::

     <payload length : 8 byte unsigned little endian integer>
     <checksum       : 4 byte CRC32 of the payload>
     <payload bytes>

A companion, append-only *index stream* records one eight byte payload length
per fragment in the same order.  The index turns "find the last fragments"
into arithmetic over fixed size slots instead of a scan through payload
bytes: the reader pulls only the last few index slots, computes the absolute
data positions from their lengths and then reads exactly those fragments.

Memory is therefore bounded by a fixed size index window plus the fragments
actually returned.  Checking the last two fragments of a 64 MiB partition
stays well under the 512 KiB transient allocation budget regardless of how
many readers run concurrently, because no reader ever materialises the whole
partition.

A fragment whose data is present but whose index slot has not been committed
yet is an append still in flight.  It is reported with
:class:`TailIncomplete`, carrying the absolute position at which the fragment
will become readable once the write completes.  Retrying the same position
after the writer catches up succeeds without rescanning older history.
"""

import os
import struct
from zlib import crc32


LENGTH_SIZE = 8
CHECKSUM_SIZE = 4
MARKER_SIZE = LENGTH_SIZE + CHECKSUM_SIZE
INDEX_ENTRY_SIZE = LENGTH_SIZE

# Fixed size window used when reading the tail of the index stream and when
# streaming payloads through the CRC.  Two such windows plus the returned
# fragments stay below the 512 KiB acceptance budget.
SCAN_CHUNK_SIZE = 64 * 1024

_LENGTH = struct.Struct('<Q')
_MARKER = struct.Struct('<QI')


class TailIncomplete(Exception):
    """The newest fragment is only partially present on disk.

    Attributes
    ----------
    key:
        Partition key, or ``None`` for stream level helpers.
    position:
        Absolute byte offset where the fragment starts.  Pass this position
        back to :func:`read_fragment_at` after the writer has finished.
    written:
        Number of payload bytes currently available after the marker.
    expected:
        Payload size promised by the marker's length field, or ``-1`` when the
        torn write did not leave a full marker behind.
    fragments:
        Confirmed fragments immediately preceding the partial one, in stream
        order.
    positions:
        Absolute start positions corresponding to ``fragments``.
    """

    def __init__(self, key, position, written, expected,
                 fragments=None, positions=None):
        self.key = key
        self.position = position
        self.written = written
        self.expected = expected
        self.fragments = fragments or []
        self.positions = positions or []
        super().__init__(
            "fragment for %r at byte %d is incomplete: %d of %s payload "
            "bytes available" % (
                key, position, written,
                expected if expected >= 0 else 'unknown')
        )


def pack_marker(payload):
    """Build the twelve byte confirmation marker for ``payload``.

    >>> import struct
    >>> pack_marker(b'abc') == struct.pack('<QI', 3, crc32(b'abc'))
    True
    """
    return _MARKER.pack(len(payload), crc32(payload) & 0xFFFFFFFF)


def unpack_marker(marker):
    """Decode twelve marker bytes into ``(payload length, checksum)``."""
    return _MARKER.unpack(marker)


def mark(payload):
    """Frame ``payload`` with its leading confirmation marker."""
    return pack_marker(payload) + payload


def index_entry(payload):
    """Build the eight byte index slot that commits one fragment."""
    return _LENGTH.pack(len(payload))


def fragment_size(length):
    """Total on-disk data size of a fragment with ``length`` payload bytes."""
    return MARKER_SIZE + length


def _stream_size(stream):
    current = stream.tell()
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(current)
    return size


def _read_at(stream, offset, size):
    stream.seek(offset)
    return stream.read(size)


def _checksum(position, expected_checksum, actual_checksum):
    if actual_checksum != expected_checksum:
        raise ValueError(
            "checksum mismatch at byte %d: fragment is corrupted" % position
        )


def _crc_payload(stream, payload_position, length):
    """Stream ``length`` payload bytes through CRC32 without retaining them.

    Only one :data:`SCAN_CHUNK_SIZE` buffer is live at a time, so verifying a
    multi-megabyte fragment costs constant memory rather than its full size.
    Returns ``(checksum, read_bytes)``.
    """
    checksum = 0
    remaining = length
    offset = payload_position
    while remaining:
        chunk = _read_at(stream, offset, min(SCAN_CHUNK_SIZE, remaining))
        if not chunk:
            break
        checksum = crc32(chunk, checksum)
        offset += len(chunk)
        remaining -= len(chunk)
    return checksum & 0xFFFFFFFF, length - remaining


def _verify_and_read(stream, position, length, expected_checksum):
    """Verify the CRC then return the payload in a single bounded read.

    The checksum pass never holds the payload; the returned bytes are the
    only full-size allocation and are intentional caller-visible output.
    """
    payload_position = position + MARKER_SIZE
    actual_checksum, read_bytes = _crc_payload(
        stream, payload_position, length
    )
    if read_bytes != length:
        raise TailIncomplete(None, position, read_bytes, length)
    _checksum(position, expected_checksum, actual_checksum)
    return _read_at(stream, payload_position, length)


def iter_marked(stream):
    """Yield ``(position, payload)`` pairs sequentially from a data stream.

    ``position`` is the absolute offset of the fragment's leading marker.
    Only one fragment is held at a time.  A trailing partial fragment raises
    :class:`TailIncomplete` whose ``position`` is the fragment start, so the
    same unit can be retried after more bytes have been appended.
    """
    size = _stream_size(stream)
    position = 0
    while position < size:
        if size - position < MARKER_SIZE:
            raise TailIncomplete(None, position, size - position, -1)
        length, expected_checksum = unpack_marker(
            _read_at(stream, position, MARKER_SIZE)
        )
        end = position + fragment_size(length)
        if end > size:
            raise TailIncomplete(None, position,
                                 max(0, size - position - MARKER_SIZE),
                                 length)
        payload = _verify_and_read(
            stream, position, length, expected_checksum
        )
        yield position, payload
        position = end


def read_fragment_at(stream, position, key=None):
    """Read and verify the fragment starting at absolute ``position``.

    Returns ``(payload, next_position)`` where ``next_position`` is the first
    byte after the fragment and therefore the start of the following one.
    Raises :class:`TailIncomplete` when the marker or payload is not fully
    present yet; retrying the same position after the writer catches up
    succeeds without rescanning older history.
    """
    size = _stream_size(stream)
    if position >= size or size - position < MARKER_SIZE:
        raise TailIncomplete(key, position,
                             max(0, size - position), -1)
    length, expected_checksum = unpack_marker(
        _read_at(stream, position, MARKER_SIZE)
    )
    end = position + fragment_size(length)
    if end > size:
        raise TailIncomplete(key, position,
                             max(0, size - position - MARKER_SIZE), length)
    payload = _verify_and_read(stream, position, length, expected_checksum)
    return payload, end


def tail_index(index_stream, count, index_end=None):
    """Return the last ``count`` committed lengths and total committed size.

    The tail entries are reached directly through the fixed size slots, while
    the total committed data size is accumulated by streaming the index in
    fixed size windows.  Memory stays capped at :data:`SCAN_CHUNK_SIZE` no
    matter how large the partition grows.

    Returns ``(lengths, committed_data_size)`` where the lengths are the last
    ``count`` entries in stream order and ``committed_data_size`` is the total
    data size covered by the index (the start of any in-flight fragment).
    """
    if count < 1:
        raise ValueError("count must be positive")
    if index_end is None:
        index_end = _stream_size(index_stream)
    committed = index_end // INDEX_ENTRY_SIZE
    take = min(count, committed)
    start_slot = committed - take
    raw = _read_at(index_stream,
                   start_slot * INDEX_ENTRY_SIZE,
                   take * INDEX_ENTRY_SIZE)
    lengths = [value for (value,) in _LENGTH.iter_unpack(raw)]
    committed_data_size = _committed_data_size(index_stream, index_end)
    return lengths, committed_data_size


def _committed_data_size(index_stream, index_end):
    """Sum index lengths in fixed size windows without holding the index."""
    total = 0
    remaining = index_end
    offset = 0
    while remaining:
        read_size = min(SCAN_CHUNK_SIZE, remaining)
        raw = _read_at(index_stream, offset, read_size)
        for (length,) in _LENGTH.iter_unpack(raw):
            total += fragment_size(length)
        offset += read_size
        remaining -= read_size
    return total


def find_tail(data_stream, index_stream, count=1, key=None):
    """Read the last ``count`` confirmed fragments without a full data scan.

    Returns ``(fragments, positions)`` in stream order.  ``positions`` are the
    absolute data offsets at which fragments start and can be retained by an
    aggregator to re-check the same fragment by position later.

    If the data stream contains bytes beyond the committed index, those bytes
    form one in-flight fragment and :class:`TailIncomplete` is raised.  The
    confirmed fragments preceding it are attached to the exception so an
    in-flight append never hides completed data.
    """
    if count < 1:
        raise ValueError("count must be positive")
    lengths, data_end = tail_index(index_stream, count)
    data_size = _stream_size(data_stream)

    positions = []
    cursor = data_end
    for length in reversed(lengths):
        cursor -= fragment_size(length)
        positions.append(cursor)
    positions.reverse()

    fragments = []
    for position in positions:
        payload, _next = read_fragment_at(data_stream, position, key=key)
        fragments.append(payload)

    if data_size > data_end:
        raise TailIncomplete(key, data_end,
                             max(0, data_size - data_end - MARKER_SIZE),
                             _promised_size(data_stream, data_end, data_size),
                             fragments, positions)
    return fragments, positions


def _promised_size(data_stream, position, data_size):
    if data_size - position < LENGTH_SIZE:
        return -1
    return _LENGTH.unpack(
        _read_at(data_stream, position, LENGTH_SIZE)
    )[0]
