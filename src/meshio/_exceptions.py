class ReadError(Exception):
    pass


class WriteError(Exception):
    pass


class CorruptionError(ReadError):
    """Raised when a file is recognizable, but physically damaged.

    The extra attributes make the report independently reproducible: ``format``
    names the detected format and ``offset``/``record_index`` are the physical
    byte offset and zero-based record index of the first damaged record.
    """

    def __init__(
        self,
        message: str = "",
        *,
        format: str | None = None,
        offset: int | None = None,
        record_index: int | None = None,
        **details,
    ):
        super().__init__(message)
        self.format = format
        self.offset = offset
        self.record_index = record_index
        self.corruption_offset = offset
        self.corrupt_record = record_index
        for key, value in details.items():
            setattr(self, key, value)
