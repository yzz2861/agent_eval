'''
Completeness receipts for ijson consumption chains.

When a consumer only exports the JSON items matched by a query, the exported
list alone cannot prove whether the scan ran to completion or stopped early
(a parse error near the end of the input, the caller closing the generator,
...). This module wraps ``ijson.items`` with a :class:`CompletenessReceipt`
that records, independently of the emitted items:

- the *query scope* (the prefix that was scanned),
- every *confirmed object boundary* (each fully built object emitted under
  the query prefix),
- the *stop reason* of the scan (normal exhaustion, parse error, unexpected
  source error, or the caller closing the generator early).

A non-hit (the absence of a match) is only proven when the corresponding
scope was scanned to completion, i.e. when ``receipt.complete`` is true.
Objects that were fully built before an early stop remain valid output, but
the receipt then explicitly reports the scan as incomplete, so a naturally
exhausted generator is never confused with an exception that terminated the
iteration early.
'''
import enum

from ijson.common import JSONError


class StopReason(enum.Enum):
    '''Why an item scan stopped.'''

    #: The underlying generator was exhausted naturally: the whole input was
    #: consumed without errors.
    COMPLETED = 'completed'
    #: The input was malformed (or truncated); a ``ijson.JSONError`` was
    #: raised by the parser. The error is available as ``receipt.error``.
    PARSE_ERROR = 'parse_error'
    #: The source raised an unexpected, non-JSON error (e.g. an I/O error).
    #: The error is available as ``receipt.error`` and is re-raised.
    SOURCE_ERROR = 'source_error'
    #: The caller closed the generator (or abandoned it) before it finished.
    CLOSED_BY_CALLER = 'closed_by_caller'


class IncompleteScanError(Exception):
    '''
    Raised by :meth:`CompletenessReceipt.require_complete` when the scan did
    not run to completion.
    '''


class ObjectBoundary:
    '''
    A confirmed object boundary: the ``index``-th object found under
    ``prefix`` was fully built and emitted.
    '''
    __slots__ = ('prefix', 'index')

    def __init__(self, prefix, index):
        self.prefix = prefix
        self.index = index

    def __repr__(self):
        return 'ObjectBoundary(prefix=%r, index=%r)' % (self.prefix, self.index)

    def __eq__(self, other):
        return (
            isinstance(other, ObjectBoundary) and
            (self.prefix, self.index) == (other.prefix, other.index)
        )

    def __ne__(self, other):
        return not (self == other)


class CompletenessReceipt:
    '''
    Records how far an item scan for one query scope progressed and why it
    stopped. Instances are created by :func:`items_with_receipt` and updated
    live while the returned iterator is consumed.
    '''

    def __init__(self, query_prefix):
        #: The query scope: the prefix passed to ``ijson.items``.
        self.query_prefix = query_prefix
        #: A :class:`StopReason` member, or ``None`` while the scan is still
        #: running (or was never started).
        self.stop_reason = None
        #: The exception that stopped the scan, if any.
        self.error = None
        #: :class:`ObjectBoundary` entries, one per fully built object
        #: emitted under the query prefix, in emission order.
        self.confirmed_boundaries = []

    @property
    def finished(self):
        '''True once the scan has stopped for any reason.'''
        return self.stop_reason is not None

    @property
    def complete(self):
        '''True iff the whole input was consumed without errors.'''
        return self.stop_reason is StopReason.COMPLETED

    @property
    def confirmed_count(self):
        '''Number of objects fully built and emitted under the query scope.'''
        return len(self.confirmed_boundaries)

    @property
    def negatives_valid(self):
        '''
        True iff negative judgments (non-hits) for the query scope are
        proven, i.e. the scope was scanned to completion. Objects already
        emitted remain valid output regardless of this flag.
        '''
        return self.complete

    def require_complete(self):
        '''Raise :class:`IncompleteScanError` unless the scan completed.'''
        if not self.complete:
            raise IncompleteScanError(
                'scan for scope %r did not complete (%s); '
                'negative judgments are not proven' % (
                    self.query_prefix, self._status()
                )
            )

    def _status(self):
        if self.stop_reason is None:
            return 'still running'
        if self.error is not None:
            return '%s: %s' % (self.stop_reason.value, self.error)
        return self.stop_reason.value

    def describe(self):
        '''Human-readable summary stating which judgments remain valid.'''
        status = self._status()
        count = self.confirmed_count
        if self.complete:
            verdict = 'negative judgments (non-hits) for this scope are valid'
        else:
            verdict = (
                'negative judgments (non-hits) for this scope are NOT valid; '
                'only the confirmed objects may be used'
            )
        return 'scope %r: %s; %d object(s) confirmed; %s' % (
            self.query_prefix, status, count, verdict
        )

    def __repr__(self):
        return 'CompletenessReceipt(query_prefix=%r, stop_reason=%r, confirmed=%d)' % (
            self.query_prefix, self.stop_reason, self.confirmed_count
        )


def _drive(items_gen, receipt):
    index = 0
    try:
        for value in items_gen:
            # The object was fully built by the pipeline, so its boundary is
            # confirmed even if the caller stops right after this yield.
            receipt.confirmed_boundaries.append(
                ObjectBoundary(receipt.query_prefix, index)
            )
            index += 1
            yield value
    except GeneratorExit:
        # The caller closed (or abandoned) the generator before it was
        # exhausted. Record it, propagate the close to the parser pipeline
        # and let the GeneratorExit propagate, as required by the generator
        # protocol.
        receipt.stop_reason = StopReason.CLOSED_BY_CALLER
        items_gen.close()
        raise
    except JSONError as exc:
        # Malformed or truncated input. The exception is not re-raised so
        # that callers can keep the objects emitted so far, but the receipt
        # records it explicitly: the scan is incomplete and no negative
        # judgment is valid.
        receipt.stop_reason = StopReason.PARSE_ERROR
        receipt.error = exc
        return
    except Exception as exc:
        # Unexpected source errors are recorded and re-raised.
        receipt.stop_reason = StopReason.SOURCE_ERROR
        receipt.error = exc
        raise
    receipt.stop_reason = StopReason.COMPLETED


def items_with_receipt(source, prefix, backend=None, **kwargs):
    '''
    Iterate like ``ijson.items(source, prefix, **kwargs)`` while filling in
    a :class:`CompletenessReceipt`.

    Returns an ``(iterator, receipt)`` pair. Consume the iterator as usual;
    the receipt is updated live and, once iteration is over (for any
    reason), tells whether the scan completed and therefore whether negative
    judgments for the query scope are proven::

        it, receipt = items_with_receipt(stream, 'rows.item')
        for row in it:
            export(row)            # completed objects are always valid
        if receipt.negatives_valid:
            assert_no_more_rows()  # only now is a non-hit proven
        else:
            receipt.require_complete()  # or handle the incomplete scan

    ``backend`` defaults to the top-level ``ijson`` module; any object
    exposing an ``items`` callable (e.g. a module from
    ``ijson.get_backend``) may be given instead. Extra keyword arguments are
    passed through to ``backend.items``.
    '''
    if backend is None:
        import ijson
        backend = ijson
    receipt = CompletenessReceipt(prefix)
    items_gen = backend.items(source, prefix, **kwargs)
    return _drive(items_gen, receipt), receipt
