"""Public tracing namespace for pluggy.

The legacy text-oriented tracer (``TagTracer``) lives in
:mod:`pluggy._tracing`; the startable/stoppable structured tracer added for
hook-call forensics lives in :mod:`pluggy._structured_trace`.  This module
re-exports the structured API under the public ``pluggy.tracing`` path.
"""

from __future__ import annotations

from ._structured_trace import JsonLinesSink
from ._structured_trace import render_trace_tree
from ._structured_trace import StructuredTracer
from ._structured_trace import TraceEvent
from ._structured_trace import TraceKind
from ._structured_trace import TraceRecord
from ._structured_trace import TraceRecorder


__all__ = [
    "JsonLinesSink",
    "StructuredTracer",
    "TraceEvent",
    "TraceKind",
    "TraceRecorder",
    "TraceRecord",
    "render_trace_tree",
]
