class DBFNotFound(IOError):
    """Raised if the DBF file was not found."""
    pass


class MemoReadError(IOError):
    """A specific memo value could not be read.

    The attributes identify the DBF record, selected field and memo
    reference when that information is available.
    """

    def __init__(self, message, record_index=None, record_number=None,
                 field_name=None, memo_index=None, memo_filename=None,
                 reason=None):
        super(MemoReadError, self).__init__(message)
        self.record_index = record_index
        self.record_number = record_number
        self.field_name = field_name
        self.memo_index = memo_index
        self.memo_filename = memo_filename
        self.reason = reason


class MissingMemoFile(MemoReadError):
    """Raised if the corresponding memo file was not found."""


class UnknownFieldError(ValueError):
    """Raised when a projected field name is not present in the table."""


__all__ = ['DBFNotFound', 'MemoReadError', 'MissingMemoFile',
           'UnknownFieldError']
