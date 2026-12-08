"""Per-channel partial reader for planar-separated multi-band TIFF archives.

The remote-sensing archive stores each band as a separate colour plane
(PlanarConfiguration = 2, one group of strips per band, or one IFD per
band).  When one plane is damaged -- for example the first strip of band
two went missing -- a naive whole-image read fails for every band.

This module reads only the strips that cover the requested rows of the
requested channels plus the necessary IFD metadata:

* healthy channels come back with their real byte order, channel index
  and available rows, and match the same channels of an undamaged source;
* a damaged channel only reports its gaps (row ranges and reasons), it
  never raises into the caller's other channels and never shifts their
  indices;
* no pixel data is ever copied between channels.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

__all__ = [
    'TiffFormatError',
    'StripGap',
    'ChannelInfo',
    'ChannelData',
    'BandArchive',
    'read_channels',
]

_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4,
              10: 8, 11: 4, 12: 8}
_TYPE_FMT = {1: 'B', 3: 'H', 4: 'I', 6: 'b', 8: 'h', 9: 'i',
             11: 'f', 12: 'd'}
_SAMPLE_FMT = {1: 'u', 2: 'i', 3: 'f'}

# TIFF tag ids used here.
T_WIDTH = 256
T_HEIGHT = 257
T_BITS = 258
T_COMPRESSION = 259
T_STRIP_OFFSETS = 273
T_SPP = 277
T_RPS = 278
T_STRIP_COUNTS = 279
T_PLANAR = 284
T_SAMPLEFORMAT = 339


class TiffFormatError(ValueError):
    """The file is not an uncompressed planar-separated classic TIFF."""


@dataclass(frozen=True)
class StripGap:
    """Rows of one channel that could not be read."""

    channel: int
    row_start: int
    row_count: int
    reason: str

    def __str__(self) -> str:
        return (f'channel {self.channel}: rows {self.row_start}..'
                f'{self.row_start + self.row_count - 1} missing ({self.reason})')


@dataclass(frozen=True)
class ChannelInfo:
    """Per-channel audit result (metadata only, no pixel data read)."""

    index: int
    width: int
    height: int
    dtype: str           # e.g. '<u4' or '>u4'; byte order is the file's own
    rows_per_strip: int
    strip_count: int
    gaps: tuple          # tuple[StripGap, ...] over the whole channel

    @property
    def ok(self) -> bool:
        return not self.gaps


@dataclass(frozen=True)
class ChannelData:
    """Rows read from one channel.

    The data member holds only the available rows, row-major, in the
    file's real byte order (see dtype).  available lists (row_start,
    row_count) segments present in data; gaps lists what is missing.
    """

    index: int
    dtype: str
    width: int
    data: bytes
    available: tuple     # tuple[(row_start, row_count), ...]
    gaps: tuple          # tuple[StripGap, ...]

    @property
    def ok(self) -> bool:
        return not self.gaps

    @property
    def row_count(self) -> int:
        return sum(count for _, count in self.available)


class _ChannelMeta:
    __slots__ = ('index', 'width', 'height', 'bits', 'dtype', 'rps',
                 'offsets', 'counts')

    def __init__(self, index, width, height, bits, dtype, rps, offsets, counts):
        self.index = index
        self.width = width
        self.height = height
        self.bits = bits
        self.dtype = dtype
        self.rps = rps
        self.offsets = offsets
        self.counts = counts


def _tag_values(byteorder, type_id, count, raw):
    if type_id in (1, 6, 7):
        return tuple(raw[:count])
    fmt = _TYPE_FMT.get(type_id)
    if fmt is None:
        raise TiffFormatError(f'unsupported tag field type {type_id}')
    size = _TYPE_SIZE[type_id] * count
    return struct.unpack(byteorder + fmt * count, raw[:size])


def _read_ifd(fh, byteorder, offset):
    fh.seek(offset)
    raw = fh.read(2)
    if len(raw) != 2:
        raise TiffFormatError('truncated IFD')
    (entry_count,) = struct.unpack(byteorder + 'H', raw)
    entries = fh.read(entry_count * 12)
    if len(entries) != entry_count * 12:
        raise TiffFormatError('truncated IFD entries')
    raw_next = fh.read(4)
    if len(raw_next) != 4:
        raise TiffFormatError('truncated IFD chain')
    (next_offset,) = struct.unpack(byteorder + 'I', raw_next)
    tags = {}
    for i in range(entry_count):
        entry = entries[i * 12:(i + 1) * 12]
        tag, type_id, count = struct.unpack(byteorder + 'HHI', entry[:8])
        size = _TYPE_SIZE.get(type_id, 1) * count
        if size <= 4:
            raw_value = entry[8:8 + size]
        else:
            (value_offset,) = struct.unpack(byteorder + 'I', entry[8:12])
            fh.seek(value_offset)
            raw_value = fh.read(size)
            if len(raw_value) != size:
                raise TiffFormatError(f'truncated value of tag {tag}')
        tags[tag] = _tag_values(byteorder, type_id, count, raw_value)
    return tags, next_offset


def _parse_ifds(fh):
    header = fh.read(8)
    if len(header) != 8:
        raise TiffFormatError('truncated header')
    if header[:2] == b'II':
        byteorder = '<'
    elif header[:2] == b'MM':
        byteorder = '>'
    else:
        raise TiffFormatError('not a TIFF file')
    magic, ifd_offset = struct.unpack(byteorder + 'HI', header[2:])
    if magic != 42:
        raise TiffFormatError('not a classic TIFF (BigTIFF is not supported)')
    ifds = []
    while ifd_offset:
        tags, ifd_offset = _read_ifd(fh, byteorder, ifd_offset)
        ifds.append(tags)
    if not ifds:
        raise TiffFormatError('no image file directory found')
    return byteorder, ifds


class BandArchive:
    """Metadata view of a planar-separated multi-band TIFF.

    Only the header and IFD metadata are read here; pixel strips are read
    on demand by read_rows().
    """

    def __init__(self, path, fh=None):
        self.path = path
        self.filesize = os.path.getsize(path)
        own = fh is None
        fh = fh if fh is not None else open(path, 'rb')
        try:
            self.byteorder, ifds = _parse_ifds(fh)
        finally:
            if own:
                fh.close()
        self._channels = self._build_channels(ifds)
        self.channels = tuple(self._audit(meta) for meta in self._channels)

    # -- metadata ------------------------------------------------------

    def _build_channels(self, ifds):
        """Split IFD tags into per-channel strip tables."""
        first = ifds[0]
        spp = first.get(T_SPP, (1,))[0]
        if len(ifds) == 1 and spp > 1:
            planar = first.get(T_PLANAR, (1,))[0]
            if planar != 2:
                raise TiffFormatError(
                    'interleaved (contig) samples are not supported')
            height = first[T_HEIGHT][0]
            rps = first.get(T_RPS, (height,))[0]
            strips_per_channel = -(-height // rps)
            offsets = first[T_STRIP_OFFSETS]
            counts = first[T_STRIP_COUNTS]
            if len(offsets) != spp * strips_per_channel:
                raise TiffFormatError('strip offset table does not match '
                                      'samples x strips-per-band')
            if len(counts) != spp * strips_per_channel:
                raise TiffFormatError('strip byte-count table does not match '
                                      'samples x strips-per-band')
            metas = []
            for channel in range(spp):
                lo = channel * strips_per_channel
                hi = lo + strips_per_channel
                metas.append(self._make_meta(first, channel,
                                             offsets[lo:hi], counts[lo:hi]))
            return metas
        # One IFD per band (single-sample pages).
        metas = []
        for index, tags in enumerate(ifds):
            if tags.get(T_SPP, (1,))[0] != 1:
                raise TiffFormatError(
                    'multi-sample pages mixed with multiple IFDs')
            offsets = tags[T_STRIP_OFFSETS]
            counts = tags[T_STRIP_COUNTS]
            if len(offsets) != len(counts):
                raise TiffFormatError('strip offset/byte-count mismatch')
            metas.append(self._make_meta(tags, index, offsets, counts))
        return metas

    def _make_meta(self, tags, index, offsets, counts):
        compression = tags.get(T_COMPRESSION, (1,))[0]
        if compression != 1:
            raise TiffFormatError(
                f'channel {index}: compressed strips are not supported')
        width = tags[T_WIDTH][0]
        height = tags[T_HEIGHT][0]
        bits = tags[T_BITS][0]
        if bits % 8:
            raise TiffFormatError(f'channel {index}: sub-byte samples '
                                  'are not supported')
        sample_format = tags.get(T_SAMPLEFORMAT, (1,))[0]
        kind = _SAMPLE_FMT.get(sample_format)
        if kind is None:
            raise TiffFormatError(f'channel {index}: unknown sample format '
                                  f'{sample_format}')
        dtype = f'{self.byteorder}{kind}{bits // 8}'
        rps = tags.get(T_RPS, (height,))[0]
        return _ChannelMeta(index, width, height, bits, dtype, rps,
                            tuple(offsets), tuple(counts))

    def _strip_error(self, meta, strip):
        offset = meta.offsets[strip]
        byte_count = meta.counts[strip]
        if byte_count == 0:
            return 'strip byte count is zero'
        if offset < 8 or offset + byte_count > self.filesize:
            return 'strip offset outside file'
        return None

    def _audit(self, meta):
        gaps = []
        for strip in range(len(meta.offsets)):
            error = self._strip_error(meta, strip)
            if error is not None:
                row_start = strip * meta.rps
                row_count = min(meta.rps, meta.height - row_start)
                gaps.append(StripGap(meta.index, row_start, row_count, error))
        return ChannelInfo(meta.index, meta.width, meta.height, meta.dtype,
                           meta.rps, len(meta.offsets), tuple(gaps))

    @property
    def channel_count(self):
        return len(self._channels)

    def strip_extents(self, channel):
        """(offset, byte_count) of every strip of one channel (metadata)."""
        meta = self._lookup(channel)
        return tuple(zip(meta.offsets, meta.counts))

    def _lookup(self, channel):
        if not 0 <= channel < len(self._channels):
            raise ValueError(f'channel {channel} out of range '
                             f'(0..{len(self._channels) - 1})')
        return self._channels[channel]

    # -- pixel data ------------------------------------------------------

    def read_rows(self, channel, row_start=0, row_count=None, *,
                  fh=None, strict=False):
        """Read row_count rows of one channel, strip by strip.

        Only the strips covering the requested rows are touched.  Missing
        strips are reported as StripGap entries (or raise EOFError when
        strict is true); available rows are returned in the file's real
        byte order.
        """
        meta = self._lookup(channel)
        if row_count is None:
            row_count = meta.height - row_start
        if not (0 <= row_start <= meta.height) or row_count < 0 \
                or row_start + row_count > meta.height:
            raise ValueError(f'rows {row_start}..{row_start + row_count - 1} '
                             f'outside image height {meta.height}')
        if row_count == 0:
            return ChannelData(channel, meta.dtype, meta.width, b'', (), ())

        row_bytes = meta.width * (meta.bits // 8)
        first_strip = row_start // meta.rps
        last_strip = (row_start + row_count - 1) // meta.rps

        own = fh is None
        fh = fh if fh is not None else open(self.path, 'rb')
        segments = []
        available = []
        gaps = []
        try:
            for strip in range(first_strip, last_strip + 1):
                seg_start = strip * meta.rps
                seg_stop = min(seg_start + meta.rps, meta.height)
                want_start = max(row_start, seg_start)
                want_stop = min(row_start + row_count, seg_stop)
                error = self._strip_error(meta, strip)
                buffer = None
                if error is None:
                    fh.seek(meta.offsets[strip])
                    buffer = fh.read(meta.counts[strip])
                    if len(buffer) != meta.counts[strip]:
                        error = 'short read'
                if error is not None:
                    if strict:
                        raise EOFError(str(StripGap(
                            channel, want_start, want_stop - want_start,
                            error)))
                    gaps.append(StripGap(channel, want_start,
                                         want_stop - want_start, error))
                    continue
                if (want_start == seg_start and want_stop == seg_stop
                        and len(buffer) == (seg_stop - seg_start) * row_bytes):
                    segment = buffer  # whole strip wanted: no extra copy
                else:
                    segment = buffer[(want_start - seg_start) * row_bytes:
                                     (want_stop - seg_start) * row_bytes]
                segments.append(segment)
                available.append((want_start, want_stop - want_start))
        finally:
            if own:
                fh.close()
        data = segments[0] if len(segments) == 1 else b''.join(segments)
        return ChannelData(channel, meta.dtype, meta.width, data,
                           tuple(available), tuple(gaps))


def read_channels(path, channels, row_start=0, row_count=None, *,
                  strict=False):
    """Read a row range of selected channels, keyed by true channel index.

    Returns {channel: ChannelData}; channels with damaged strips appear
    with their gaps reported and do not affect the other channels.
    """
    archive = BandArchive(path)
    result = {}
    with open(path, 'rb') as fh:
        for channel in channels:
            result[channel] = archive.read_rows(
                channel, row_start, row_count, fh=fh, strict=strict)
    return result
