class FileFormatError(Exception):
    """Raised when the format of given file is unsupported or unrecognized."""

    pass


class ParseError(Exception):
    """Raised when the file cannot be parsed correctly."""

    pass


class DecryptionError(Exception):
    """Raised when the file cannot be decrypted."""

    pass


class EncryptionError(Exception):
    """Raised when the file cannot be encrypted."""

    pass


class MaterialError(EncryptionError):
    """Raised when random encryption material cannot be obtained or recorded."""

    pass


class MaterialSourceError(MaterialError):
    """Raised when a random material source returns an unusable value."""

    pass


class MaterialReuseError(MaterialError):
    """Raised when a random material value would be reused for the same purpose."""

    pass


class MaterialLedgerError(MaterialError):
    """Raised when the persistent material ledger cannot honour an operation."""

    pass


class ActiveMaterialOperationError(MaterialLedgerError):
    """Raised when a logical wrapping operation is still active."""

    pass


#: Backwards/forwards friendly aliases used by some callers.
RandomMaterialError = MaterialError
MaterialProviderError = MaterialError


class InvalidKeyError(DecryptionError):
    """Raised when the given password or key is incorrect or cannot be verified."""

    pass
