from typing import Any

from mcap.opcode import Opcode


class McapError(Exception):
    pass


class InvalidMagic(McapError):
    def __init__(self, bad_magic: Any):
        super().__init__(f"not a valid MCAP file, invalid magic: {bad_magic}")


class DecoderNotFoundError(McapError):
    pass


class EndOfFile(McapError):
    """Raised when the input ends before a complete record can be read.

    ``offset`` is the absolute input position at which the incomplete read began,
    ``last_record_offset`` is the position immediately after the last record that was
    fully read and delivered, and ``record_start_offset`` is the position of the record
    whose read was cut short. The latter two are filled in by
    :class:`~mcap.stream_reader.StreamReader`, which is what makes partial results safe
    to persist: everything before ``last_record_offset`` is complete.
    """

    def __init__(
        self,
        offset: Any = None,
        requested: Any = None,
        received: Any = None,
    ):
        self.offset = offset
        self.requested = requested
        self.received = received
        self.last_record_offset = None
        self.record_start_offset = None
        if offset is None:
            message = "unexpected end of file"
        elif requested is None:
            message = f"unexpected end of file at offset {offset}"
        else:
            message = (
                f"unexpected end of file at offset {offset}: wanted {requested} bytes, "
                f"got {received}"
            )
        super().__init__(message)

    @property
    def last_record_end(self) -> Any:
        """Alias for :attr:`last_record_offset`."""
        return self.last_record_offset

    def __str__(self) -> str:
        message = super().__str__()
        if self.last_record_offset is not None:
            message += (
                f"; last complete record ends at offset {self.last_record_offset}"
            )
        return message


class RecordLengthLimitExceeded(McapError):
    def __init__(self, opcode: int, length: int, limit: int):
        opcode_name = f"unknown (opcode {opcode})"
        try:
            opcode_name = Opcode(opcode).name
        except ValueError:
            # unknown opcode will trigger a ValueError
            pass
        super().__init__(
            f"{opcode_name} record has length {length} that exceeds limit {limit}",
        )


class UnsupportedCompressionError(McapError):
    def __init__(self, compression: str):
        super().__init__(f"unsupported compression type {compression}")
