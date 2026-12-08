import io
import struct
import tempfile

import pcapng.blocks as blocks
from pcapng.constants.block_types import BLK_RESERVED, BLK_RESERVED_CORRUPTED
from pcapng.exceptions import CorruptedFile, StreamEmpty, TruncatedFile
from pcapng.structs import (
    SECTION_HEADER_MAGIC,
    read_block_data,
    read_int,
    read_section_header,
)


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

    :param stream:
        a file-like object from which to read the data.
        If you need to parse data from some string you have entirely in-memory,
        just wrap it in a :py:class:`io.BytesIO` object.
    """

    __slots__ = ["stream", "current_section", "endianness", "block_offset"]

    def __init__(self, stream):
        self.stream = self._spool_nonseekable_stream(stream)
        self.current_section = None
        self.endianness = "="
        self.block_offset = None

    def _spool_nonseekable_stream(self, stream):
        try:
            if stream.seekable():
                return stream
        except (AttributeError, OSError, io.UnsupportedOperation):
            pass

        spool = tempfile.SpooledTemporaryFile(max_size=65536)
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            spool.write(chunk)
        spool.seek(0)
        return spool

    def __iter__(self):
        while True:
            try:
                yield self._read_next_block()
            except StreamEmpty:
                return

    def _read_next_block(self):
        self.block_offset = self.stream.tell()
        block_type = self._read_int(32, False)

        if block_type == SECTION_HEADER_MAGIC:
            block = self._read_section_header()
            self.current_section = block
            self.endianness = block.endianness
            return block

        if self.current_section is None:
            raise ValueError("File not starting with a proper section header")

        block = self._read_block(block_type)

        return block

    def _read_section_header(self):
        """
        Section information headers are special blocks in that they
        modify the state of the FileScanner instance (to change current
        section / endianness)
        """

        section_info = read_section_header(self.stream)
        self.endianness = section_info["endianness"]  # todo: use property?

        # todo: make this use the standard schema facilities as well!
        return blocks.SectionHeader(
            raw=section_info["data"], endianness=section_info["endianness"]
        )

    def _read_block(self, block_type):
        """
        Read the block payload and pass to the appropriate block constructor
        """
        if block_type in blocks.KNOWN_BLOCKS:
            data = read_block_data(self.stream, endianness=self.endianness)
            # This is a known block -- instantiate it
            return self.current_section.new_member(
                blocks.KNOWN_BLOCKS[block_type], raw=data
            )

        if any(low <= block_type <= high for low, high in BLK_RESERVED_CORRUPTED):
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

        return self._read_unknown_block(block_type)

    def _read_unknown_block(self, block_type):
        block_offset = self.block_offset
        return self._read_unknown_block_seekable(
            block_type, block_offset, self.stream
        )

    def _read_unknown_block_seekable(self, block_type, block_offset, stream):
        length_raw = self._read_available_bytes(4)
        if len(length_raw) < 4:
            stream.seek(block_offset)
            raise self._truncated_unknown_block(
                block_type,
                stream,
                block_offset,
                block_offset + 4 + len(length_raw),
                None,
                None,
                ["block length"],
            )

        block_length = struct.unpack(self.endianness + "I", length_raw)[0]
        if block_length < 12 or block_length % 4:
            raise CorruptedFile("Invalid block length: {}".format(block_length))

        end_offset = block_offset + block_length
        stream.seek(0, 2)
        stream_end = stream.tell()
        stream.seek(block_offset)

        if stream_end < end_offset:
            raw_length = stream_end - block_offset
            stream.seek(block_offset)
            missing_items = self._missing_block_items(raw_length, block_length)
            raise self._truncated_unknown_block(
                block_type,
                stream,
                block_offset,
                raw_length,
                block_length,
                None,
                missing_items,
            )

        stream.seek(end_offset - 4)
        trailer = stream.read(4)
        trailer_length = struct.unpack(self.endianness + "I", trailer)[0]
        if trailer_length != block_length:
            raise CorruptedFile(
                "Mismatching block lengths: {0} and {1}".format(
                    block_length, trailer_length
                )
            )

        stream.seek(end_offset)
        return blocks.UnknownBlock(
            block_type,
            None,
            section=self.current_section,
            raw_stream=stream,
            raw_offset=block_offset,
            raw_length=block_length,
            declared_length=block_length,
        )

    def _read_available_bytes(self, size):
        data = b""
        while len(data) < size:
            chunk = self.stream.read(size - len(data))
            if not chunk:
                break
            data += chunk
        return data

    @staticmethod
    def _missing_block_items(raw_length, declared_length):
        missing = []
        if raw_length < 8:
            missing.append("block length")
        if raw_length < declared_length - 4:
            missing.append("block payload")
        if raw_length < declared_length:
            missing.append("trailing block length")
        return missing

    def _truncated_unknown_block(
        self,
        block_type,
        stream,
        block_offset,
        raw_length,
        declared_length,
        prefix_data,
        missing_items,
    ):
        if prefix_data is None:
            stream.seek(block_offset)
            prefix_stream = stream
            prefix_offset = block_offset
        else:
            prefix_stream = None
            prefix_offset = None

        partial_block = blocks.UnknownBlock(
            block_type,
            prefix_data,
            section=self.current_section,
            raw_stream=prefix_stream,
            raw_offset=prefix_offset,
            raw_length=raw_length,
            declared_length=declared_length,
            missing_items=missing_items,
        )
        return TruncatedFile(
            "Incomplete block of type 0x{0:08X}".format(block_type),
            partial_block=partial_block,
        )

    def _read_int(self, size, signed=False):
        """
        Read an integer from the stream, using current endianness
        """
        return read_int(self.stream, size, signed=signed, endianness=self.endianness)
