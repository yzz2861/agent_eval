import enum
import io
import struct
from collections import namedtuple

import pcapng.blocks as blocks
from pcapng.constants.block_types import BLK_RESERVED, BLK_RESERVED_CORRUPTED
from pcapng.exceptions import (
    CorruptedFile,
    StreamEmpty,
    TruncatedBlock,
    TruncatedFile,
)
from pcapng.structs import (
    BYTE_ORDER_MAGIC,
    SECTION_HEADER_MAGIC,
    read_block_data,
    read_int,
    read_section_header,
)

#: Maximum amount of historical data (in bytes) that may be read in
#: order to confirm a file position when resuming an interrupted scan.
RESUME_LOOKBACK_LIMIT = 256 * 1024

_SECTION_HEADER_MAGIC_BYTES = struct.pack(">I", SECTION_HEADER_MAGIC)

_BYTE_ORDER_MAGIC_BYTES = {
    "<": struct.pack("<I", BYTE_ORDER_MAGIC),
    ">": struct.pack(">I", BYTE_ORDER_MAGIC),
}

_HYPOTHESIS_BYTEORDERS = (("little", "<"), ("big", ">"))


class ScanStatus(enum.Enum):
    """
    Outcome of a single FileScanner.poll() call.
    """

    #: A block was fully read and delivered; the confirmed offset
    #: moved past it.
    BLOCK_COMPLETE = "block_complete"

    #: The tail block is incomplete (eg. its payload was received but
    #: the trailing block length is missing or short); nothing was
    #: delivered for it, and the attached offset is the confirmed
    #: position from which a later scan can resume.
    TAIL_TRUNCATED = "tail_truncated"

    #: The stream ended cleanly, exactly on a block boundary.
    END_OF_STREAM = "end_of_stream"


#: Result of FileScanner.poll(): status is a ScanStatus member, block
#: is the delivered block (or None), offset is the confirmed file
#: position after the call.
ScanResult = namedtuple("ScanResult", ["status", "block", "offset"])


class _OffsetTracker(object):
    """
    Wrap a stream, keeping track of the absolute offset of the read
    position, so the scanner can report confirmable file positions
    even for streams that do not provide tell().
    """

    __slots__ = ["raw", "_offset"]

    def __init__(self, stream, offset=0):
        self.raw = stream
        self._offset = offset

    def read(self, size=-1):
        data = self.raw.read(size)
        self._offset += len(data)
        return data

    def seek(self, offset, whence=0):
        position = self.raw.seek(offset, whence)
        self._offset = position
        return position

    def tell(self):
        return self._offset


class FileScanner(object):
    """
    pcap-ng file scanner.

    This object can be iterated to get blocks out of a pcap-ng
    stream (a file or file-like object providing a .read() method).

    Example usage:

        .. code-block:: python

            from pcapng import FileScanner

            with open('/tmp/mycapture.pcap', 'rb') as fp:
                scanner = FileScanner(fp)
                for block in scanner:
                    pass  # do something with the block...

    The scanner keeps track of how far the stream was *completely*
    read: the confirmed_offset property is the position just past the
    last fully delivered block. If the stream ends in the middle of a
    block (eg. an interrupted transfer), a TruncatedBlock exception is
    raised, carrying the same position in its offset attribute. Once
    the missing data has been appended, scanning can be restarted from
    that position with the resume() classmethod, which delivers the
    interrupted block exactly once.

    :param stream:
        a file-like object from which to read the data.
        If you need to parse data from some string you have entirely in-memory,
        just wrap it in a :py:class:io.BytesIO object.
    """

    __slots__ = [
        "stream",
        "current_section",
        "endianness",
        "_io",
        "_confirmed_offset",
    ]

    def __init__(self, stream):
        self.stream = stream
        self._io = _OffsetTracker(stream)
        self.current_section = None
        self.endianness = "="
        self._confirmed_offset = 0

    @property
    def position(self):
        """Current absolute offset of the read position in the stream."""
        return self._io.tell()

    @property
    def confirmed_offset(self):
        """
        Offset just past the last block that was completely read.

        Everything before this position was fully delivered; a later
        scan can safely resume from it (see the resume() classmethod).
        """
        return self._confirmed_offset

    def __iter__(self):
        while True:
            try:
                yield self._read_next_block()
            except StreamEmpty:
                return

    def poll(self):
        """
        Read the next block, reporting the outcome as a ScanResult
        instead of raising end-of-stream exceptions.

        The returned status is one of:

        - ScanStatus.BLOCK_COMPLETE: a block was fully read and is
          attached to the result; confirmed_offset moved past it.
        - ScanStatus.TAIL_TRUNCATED: the tail block is incomplete (eg.
          payload received, trailing length missing); nothing was
          delivered for it and the attached offset is the confirmed
          position to resume from after the data is completed.
        - ScanStatus.END_OF_STREAM: the stream ended cleanly on a
          block boundary.
        """
        try:
            block = self._read_next_block()
        except TruncatedBlock as exc:
            return ScanResult(ScanStatus.TAIL_TRUNCATED, None, exc.offset)
        except StreamEmpty:
            return ScanResult(ScanStatus.END_OF_STREAM, None, self._confirmed_offset)
        return ScanResult(ScanStatus.BLOCK_COMPLETE, block, self._confirmed_offset)

    @classmethod
    def resume(cls, stream, offset, max_lookback=RESUME_LOOKBACK_LIMIT):
        """
        Resume scanning a seekable stream from a previously confirmed
        offset (eg. confirmed_offset, or the offset carried by a
        TruncatedBlock exception).

        The position is confirmed before scanning restarts: the block
        chain is walked backwards from the offset, reading at most
        max_lookback bytes of historical data (default
        RESUME_LOOKBACK_LIMIT, 256 KiB). If the offset cannot be
        confirmed to sit on a block boundary within that budget,
        CorruptedFile is raised.

        Blocks before the offset are not delivered again: the first
        block produced by the returned scanner is the one starting
        exactly at the offset, so a block whose delivery was
        interrupted is delivered exactly once. Only the given stream
        is repositioned; other readers of the same underlying data are
        not affected.

        :param stream: a seekable file-like object.
        :param offset: a previously confirmed file position.
        :param max_lookback: maximum amount of historical data to read
            in order to confirm the position.
        """
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if offset == 0:
            return cls(stream)

        window_start = max(0, offset - max_lookback)
        stream.seek(window_start)
        window = stream.read(offset - window_start)
        if len(window) < offset - window_start:
            raise CorruptedFile(
                "Cannot resume from offset {0}: stream ends before it".format(offset)
            )

        endianness, shb_offset = _confirm_block_boundary(window)

        scanner = cls(stream)
        scanner._io.seek(offset)
        scanner.endianness = endianness
        if shb_offset is not None:
            shb_length = struct.unpack(
                endianness + "I", window[shb_offset + 4 : shb_offset + 8]
            )[0]
            section_info = read_section_header(
                io.BytesIO(window[shb_offset + 4 : shb_offset + shb_length])
            )
            scanner.current_section = blocks.SectionHeader(
                raw=section_info["data"], endianness=section_info["endianness"]
            )
            scanner.endianness = section_info["endianness"]
        else:
            # The section header is beyond the lookback budget; fall
            # back to a detached section with the confirmed endianness.
            # Interfaces described before the resume point are unknown.
            scanner.current_section = blocks.SectionHeader(endianness=endianness)
        scanner._confirmed_offset = offset
        return scanner

    def _read_next_block(self):
        block_offset = self._io.tell()

        try:
            block_type = self._read_int(32, False)
        except TruncatedFile as exc:
            # Partial block type: the stream was cut right here.
            raise TruncatedBlock(
                "Incomplete block at offset {0}: {1}".format(block_offset, exc),
                offset=block_offset,
            ) from exc

        try:
            if block_type == SECTION_HEADER_MAGIC:
                block = self._read_section_header()
                self.current_section = block
                self.endianness = block.endianness
            else:
                if self.current_section is None:
                    raise ValueError("File not starting with a proper section header")
                block = self._read_block(block_type)
        except (StreamEmpty, TruncatedFile) as exc:
            # The stream ended before the block was complete (eg. the
            # payload was read but the trailing length is missing).
            raise TruncatedBlock(
                "Incomplete block at offset {0}: {1}".format(block_offset, exc),
                offset=block_offset,
                block_type=block_type,
            ) from exc

        self._confirmed_offset = self._io.tell()
        return block

    def _read_section_header(self):
        """
        Section information headers are special blocks in that they
        modify the state of the FileScanner instance (to change current
        section / endianness)
        """

        section_info = read_section_header(self._io)
        self.endianness = section_info["endianness"]  # todo: use property?

        # todo: make this use the standard schema facilities as well!
        return blocks.SectionHeader(
            raw=section_info["data"], endianness=section_info["endianness"]
        )

    def _read_block(self, block_type):
        """
        Read the block payload and pass to the appropriate block constructor
        """
        data = read_block_data(self._io, endianness=self.endianness)

        if block_type in blocks.KNOWN_BLOCKS:
            # This is a known block -- instantiate it
            return self.current_section.new_member(
                blocks.KNOWN_BLOCKS[block_type], raw=data
            )

        if block_type in BLK_RESERVED_CORRUPTED:
            raise CorruptedFile(
                "Block type 0x{0:08X} is reserved to detect a corrupted file".format(
                    block_type
                )
            )

        if block_type == BLK_RESERVED:
            raise CorruptedFile(
                "Block type 0x00000000 is reserved and should not be used "
                "in capture files!"
            )

        return blocks.UnknownBlock(block_type, data)

    def _read_int(self, size, signed=False):
        """
        Read an integer from the stream, using current endianness
        """
        return read_int(self._io, size, signed=signed, endianness=self.endianness)


def _confirm_block_boundary(window):
    """
    Confirm that the end of window sits on a block boundary.

    The block chain contained in window is walked backwards, checking
    that the trailing length of each block matches its leading length.
    Returns an (endianness, shb_offset) tuple, where shb_offset is the
    offset of the closest section header within the window, or None if
    the section started before the window.

    Raises CorruptedFile if the end of the window cannot be confirmed
    to be a block boundary from the available data.
    """
    candidates = []
    for byteorder, endianness in _HYPOTHESIS_BYTEORDERS:
        result = _walk_block_chain(window, byteorder)
        if result is None:
            continue
        shb_offset = result[1]
        if shb_offset is None:
            candidates.append(endianness)
            continue
        # A section header settles the endianness beyond doubt.
        bom = window[shb_offset + 8 : shb_offset + 12]
        if bom == _BYTE_ORDER_MAGIC_BYTES[endianness]:
            return endianness, shb_offset
    if len(candidates) == 1:
        return candidates[0], None
    if not candidates:
        raise CorruptedFile(
            "Cannot confirm a block boundary at the end of the lookback window"
        )
    raise CorruptedFile("Ambiguous endianness while confirming block boundary")


def _walk_block_chain(window, byteorder):
    """
    Walk the block chain backwards from the end of window.

    Returns a (verified_blocks, shb_offset) tuple, where shb_offset is
    the offset of the closest section header in the window (or None),
    or None if the data does not form a valid chain of blocks ending
    exactly at the window end.
    """
    pos = len(window)
    verified = 0
    while pos >= 4:
        trailer = window[pos - 4 : pos]
        length = int.from_bytes(trailer, byteorder)
        if length < 12 or length % 4 != 0:
            return None
        start = pos - length
        if start < 0:
            # The chain continues past the lookback window; the
            # boundary is confirmed only if at least one whole block
            # could be verified within the window.
            return (verified, None) if verified else None
        if window[start + 4 : start + 8] != trailer:
            return None
        verified += 1
        if window[start : start + 4] == _SECTION_HEADER_MAGIC_BYTES:
            return verified, start
        pos = start
    if pos == 0 and verified:
        return verified, None
    return None
