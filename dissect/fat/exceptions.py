from __future__ import annotations


class Error(Exception):
    pass


class InvalidHeaderMagic(Error):
    pass


class InvalidBPB(Error):
    pass


class BadClusterError(Error):
    pass


class FreeClusterError(Error):
    pass


class EmptyDirectoryError(Error):
    pass


class LastEmptyDirectoryError(Error):
    pass


class InvalidDirectoryError(Error):
    pass


class DirectoryLoopError(InvalidDirectoryError):
    """A directory or cluster chain refers back to itself or an ancestor."""


DirectoryCycleError = DirectoryLoopError
CircularDirectoryError = DirectoryLoopError


class FileNotFoundError(Error, FileNotFoundError):
    pass


class IsADirectoryError(Error, IsADirectoryError):
    pass


class NotADirectoryError(Error, NotADirectoryError):
    pass
