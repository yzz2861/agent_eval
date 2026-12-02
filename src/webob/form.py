"""
Streaming form reception entry point for WebOb.

The implementation lives in :mod:`webob.streamform`; this module provides
the short ``webob.form`` import path for the continuous form receiver.
See :class:`webob.streamform.StreamFormReader` and
:func:`webob.streamform.iter_form` for details.
"""

from webob.streamform import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_SPOOL_MAX_SIZE,
    FormField,
    FormItem,
    FormParser,
    FormPart,
    FormReceiver,
    StreamFormItem,
    StreamFormReader,
    iter_form,
    parse_form,
    receive_form,
    stream_form,
)

__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "DEFAULT_SPOOL_MAX_SIZE",
    "FormItem",
    "FormField",
    "FormPart",
    "StreamFormItem",
    "StreamFormReader",
    "FormParser",
    "FormReceiver",
    "iter_form",
    "stream_form",
    "receive_form",
    "parse_form",
]
