"""Types used to report data that could not be read from a TDMS file."""

from dataclasses import dataclass


class TdmsReadError(ValueError):
    """Raised in strict mode when TDMS data cannot be read."""

    def __init__(self, read_error):
        super().__init__(str(read_error))
        self.read_error = read_error


@dataclass(frozen=True, slots=True)
class ReadError:
    """Details of data that could not be read.

    String byte ranges use half-open Python-style intervals.
    """

    channel_path: str
    segment_index: int
    chunk_index: int
    record_range: tuple
    string_byte_range: tuple
    file_byte_range: tuple
    message: str


@dataclass(frozen=True, slots=True)
class StringReadContext:
    """Context needed to validate and diagnose a block of string values."""

    channel_path: str
    segment_index: int
    chunk_index: int
    data_size: int
    available_size: int | None


class ReadErrorCollector:
    """Collects read errors or raises immediately in strict mode."""

    __slots__ = ['strict', 'errors']

    def __init__(self, strict=False):
        self.strict = strict
        self.errors = []

    def add(self, read_error):
        if self.strict:
            raise TdmsReadError(read_error)
        self.errors.append(read_error)
