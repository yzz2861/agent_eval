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


class InvalidKeyError(DecryptionError):
    """Raised when the given password or key is incorrect or cannot be verified."""

    pass


class ApprovalError(Exception):
    """Raised when an offline approval check fails."""

    pass


class ApprovalSignatureError(ApprovalError):
    """Raised when the approval signature does not verify."""

    pass


class ApprovalExpiredError(ApprovalError):
    """Raised when the approval is past its expiry time."""

    pass


class ApprovalDigestMismatchError(ApprovalError):
    """Raised when the file digest does not match the approved digest."""

    pass


class ApprovalFormatMismatchError(ApprovalError):
    """Raised when the file format does not match the approved format."""

    pass


class ApprovalAlreadyDeliveredError(ApprovalError):
    """Raised when a result is delivered twice under the same approval."""

    pass


class ReadGrantRevokedError(ApprovalError):
    """Raised when a read grant was revoked before its result was delivered."""

    pass
