class NRRDError(Exception):
    """Exceptions for NRRD class."""
    pass


class NRRDBoundaryError(NRRDError):
    """Base class for errors involving an NRRD segment boundary."""

    def __init__(self, message: str, result: object = None):
        super().__init__(message)
        self.result = result


class NRRDTruncatedDataError(NRRDBoundaryError):
    """The declared data payload ends before all declared values are available."""


class NRRDTrailingSuffixError(NRRDBoundaryError):
    """A standalone NRRD segment is followed by unaccounted bytes."""
