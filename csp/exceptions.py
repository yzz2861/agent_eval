class CSPNonceError(Exception):
    pass


class TemplateAuditError(ValueError):
    """Raised when an offline template audit input is structurally invalid."""
