class UnableToReadBaselineError(ValueError):
    """Think of this as a 404, if getting a baseline had a HTTPError code."""
    pass


class InvalidBaselineError(ValueError):
    """Think of this as a 400, if getting a baseline had a HTTPError code."""
    pass


class InvalidFile(ValueError):
    """Think of this as a 400, if FileNotFoundError was a 404 HTTPError code."""
    pass


class SecretNotFoundOnSpecifiedLineError(Exception):
    def __init__(self, line: int) -> None:
        super().__init__(
            'ERROR: Secret not found on line {}!\n'.format(line)
            + 'Try recreating your baseline to fix this issue.',
        )


class NoLineNumberError(Exception):
    def __init__(self) -> None:
        super().__init__(
            'ERROR: No line numbers found in baseline! Line numbers are needed '
            'for auditing secret occurrences. Try recreating your baseline to fix '
            'this issue.',
        )


class RevocationError(ValueError):
    """Base error for the rotation revocation ledger workflow."""
    pass


class InvalidRevocationLedgerError(RevocationError):
    """Think of this as a 400, if reading the ledger had a HTTP status code."""
    pass


class InstanceNotFoundError(RevocationError):
    """Raised when a sign-off or claim references an unknown instance id."""
    pass


class UnclaimedInstanceError(RevocationError):
    """Raised when sign-off is attempted before an owner claims the instance."""
    pass


class UnapprovedDomainError(RevocationError):
    """Raised when sign-off targets a domain outside the approved copy list."""
    pass
