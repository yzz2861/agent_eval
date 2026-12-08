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


class TruncatedBlock(TruncatedFile):
    """
    Exception used to indicate that a block was only partially read
    before the stream ended (eg. the block payload was fully received
    but the trailing block length is missing or incomplete).

    .. attribute:: offset

        Offset, in bytes from the stream start, of the beginning of the
        incomplete block. This is the last position in the stream that
        was confirmed to be a block boundary: everything before it was
        fully delivered, and a reader restarting after an interruption
        can safely resume from it (see the FileScanner.resume()
        classmethod in pcapng.scanner).

    .. attribute:: block_type

        The type of the incomplete block, if it could be read.
    """

    def __init__(self, message, offset=None, block_type=None):
        super(TruncatedBlock, self).__init__(message)
        self.offset = offset
        self.block_type = block_type


class BadMagic(PcapngLoadError):
    """
    Exception used to indicate a failure due to some bad magic
    number encountered (either the file magic or section header
    byte order marker).
    """

    pass
