#-------------------------------------------------------------------------------
# elftools: common/exceptions.py
#
# Exception classes for elftools
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
class ELFError(Exception):
    pass

class ELFRelocationError(ELFError):
    pass

class ELFParseError(ELFError):
    pass

class ELFCompressionError(ELFError):
    pass

class ELFDebugLinkError(ELFError):
    """Base class for errors involving a .gnu_debuglink companion.

    The error exposes the companion filename and checksums so callers can
    present a useful diagnostic without having to parse the message.
    """
    status = 'error'

    def __init__(
        self,
        message: str,
        *,
        filename: str | None = None,
        expected_checksum: int | None = None,
        actual_checksum: int | None = None,
    ) -> None:
        super().__init__(message)
        self.filename = filename
        self.expected_checksum = expected_checksum
        self.actual_checksum = actual_checksum
        self.reason = self.status
        self.kind = self.status
        self.state = self.status

    @property
    def is_incomplete(self) -> bool:
        return self.status == 'incomplete'

    @property
    def is_mismatch(self) -> bool:
        return self.status == 'mismatch'

    @property
    def is_partial(self) -> bool:
        return self.is_incomplete

class ELFDebugLinkIncompleteError(ELFDebugLinkError):
    """The companion is still arriving, or its ELF layout is truncated."""
    status = 'incomplete'

class ELFDebugLinkMismatchError(ELFDebugLinkError):
    """The companion is complete ELF data, but belongs to another file."""
    status = 'mismatch'


# Concise aliases for callers that use the section name without the ELF
# prefix.
DebugLinkError = ELFDebugLinkError
DebugLinkIncompleteError = ELFDebugLinkIncompleteError
DebugLinkMismatchError = ELFDebugLinkMismatchError
ELFDebugLinkChecksumMismatchError = ELFDebugLinkMismatchError

class DWARFError(Exception):
    pass
