class PcapngException(Exception):
    """Base for all the pcapng exceptions"""

    pass


class PcapngWarning(Warning):
    """Base for all the pcapng warnings"""

    pass


class PcapngLoadError(PcapngException):
    """Indicate an error while loading a pcapng file"""

    pass


class PcapngDumpError(PcapngException):
    """Indicate an error while writing a pcapng file"""

    pass


class PcapngStrictnessError(PcapngException):
    """Indicate a condition about poorly formed pcapng files"""


class PcapngStrictnessWarning(PcapngWarning):
    """Indicate a condition about poorly formed pcapng files"""


class StreamEmpty(PcapngLoadError):  # End of stream
    """
    Exception indicating that the end of the stream was reached
    and exactly zero bytes were read; usually it simply indicates
    we reached the end of the stream and no further content is
    available for reading.
    """

    pass


class CorruptedFile(PcapngLoadError):
    """
    Exception used to indicate that something is wrong with the
    file structure, possibly due to data corruption.
    """

    pass


class TruncatedFile(PcapngLoadError):
    """
    Exception used to indicate that not all the required bytes
    could be read before stream end, but the read length was
    non-zero, indicating a possibly truncated stream.
    """

    pass


class BadMagic(PcapngLoadError):
    """
    Exception used to indicate a failure due to some bad magic
    number encountered (either the file magic or section header
    byte order marker).
    """

    pass


def annotate_parse_error(error, block=None, fields=None):
    """Attach partial parse information to an exception.

    Callers that stop scanning because of a truncated or corrupted record can
    still inspect the fields which were decoded before the problem was found:
    ``fields_read`` is true, while ``record_confirmed`` remains false because
    the trailing record length could not be validated.
    """
    if fields is None and block is not None:
        fields = getattr(block, "_decoded", None)

    if fields is not None:
        error.fields = fields
        error.metadata = fields
    elif not hasattr(error, "fields"):
        error.fields = None
        error.metadata = None

    error.block = block
    error.partial_block = block
    error.fields_read = bool(fields) or bool(
        getattr(block, "fields_read", False) if block is not None else False
    )
    error.record_confirmed = bool(
        getattr(block, "record_confirmed", False) if block is not None else False
    )
    error.boundary_confirmed = error.record_confirmed
    error.complete = error.record_confirmed
    if block is not None:
        error.record_length = getattr(block, "record_length", None)
        error.block_type = getattr(block, "block_type", None)
    return error
