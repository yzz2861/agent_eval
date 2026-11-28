import contextlib


__version__ = "2.7.0"


with contextlib.suppress(ImportError):
    from .sanitizer import *  # noqa: F403

with contextlib.suppress(ImportError):
    from .notices import (  # noqa: F401
        DEFAULT_NOTICE_TEMPLATE,
        ExternalLinkNoticePolicy,
        LinkNoticeContext,
        LinkNoticeIssue,
        LinkNoticeReport,
    )
