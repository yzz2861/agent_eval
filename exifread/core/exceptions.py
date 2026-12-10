"""Exception classes."""


class ExifError(Exception):
    """Base class for all errors."""


class InvalidExif(ExifError):
    """The EXIF is invalid."""


class ExifNotFound(ExifError):
    """The EXIF could not be found."""


class PngChunkVerificationError(InvalidExif, ValueError):
    """A selected PNG chunk did not reach a verifiable final state."""


class PngChunkChecksumMismatchError(PngChunkVerificationError):
    """The selected PNG chunk payload is complete but its CRC does not match."""


class PngChunkTruncatedError(PngChunkVerificationError):
    """The selected PNG chunk ends before its declared data or CRC is complete."""
