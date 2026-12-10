class DBFNotFound(IOError):
    """Raised if the DBF file was not found."""
    pass


class MissingMemoFile(IOError):
    """Raised if the corresponding memo file was not found."""


class AuditError(Exception):
    """Base class for audit related errors."""


class AuditStateConflict(AuditError):
    """Raised when a checkpoint would overwrite a different audit state."""


class AuditVerificationError(AuditError):
    """Raised when a checkpoint cannot be verified against the DBF file."""


class ReadBudgetExceeded(AuditError):
    """Raised when an audit reads more bytes than the allowed budget."""


__all__ = ['DBFNotFound', 'MissingMemoFile', 'AuditError',
           'AuditStateConflict', 'AuditVerificationError',
           'ReadBudgetExceeded']
