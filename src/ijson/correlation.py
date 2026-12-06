'''Correlation-centric alias for the deferred identity layer.

The implementation lives in ijson.deferred_identity; this module
re-exports the same public API under the correlation name used by the
streaming-correlation vocabulary.
'''

from ijson.deferred_identity import *  # noqa: F401,F403
from ijson.deferred_identity import (  # noqa: F401
    CorrelatedEvent,
    CorrelationRef,
    CorrelationTrace,
    DeferredIdentityBinder,
    IdentityMissing,
    record_correlation,
)

__all__ = [name for name in globals() if not name.startswith('_')]
