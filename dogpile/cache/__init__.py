from .backends import register_backend
from .proxy import WriteFeedbackBatch
from .proxy import WriteFeedbackProxy
from .proxy import WriteOutcome
from .proxy import WriteReceipt
from .region import CacheRegion
from .region import make_region
from .. import __version__

# backwards compat

__all__ = [
    "CacheRegion",
    "WriteFeedbackBatch",
    "WriteFeedbackProxy",
    "WriteOutcome",
    "WriteReceipt",
    "make_region",
    "register_backend",
    "__version__",
]
