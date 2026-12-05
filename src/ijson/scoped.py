'''
Optional scoped aggregation over streaming parse events.

This module implements an opt-in, backend-independent layer on top of the
usual ``ijson.parse`` events. It is meant for consumers of very large JSON
documents -- think of a single root object holding many independent sections
-- that want to publish per-section statistics as soon as each section has
been read, while still being able to tell exactly which statistics are
invalid if the document turns out to be truncated before its upper levels
are closed.

The :class:`ScopedAggregator` is fed ``(prefix, event, value)`` triples as
they are produced by ``ijson.parse`` (or ``ijson.parse_async``). Every time a
tracked container opens, a *scope* is opened; while it is open its
accumulator is a *tentative* value that can be inspected at any moment via
:attr:`ScopedAggregator.tentative`. When the container closes cleanly the
scope is *committed* and its value is final. If parsing fails (for instance
with :class:`ijson.IncompleteJSONError` because the input was truncated), the
caller invokes :meth:`ScopedAggregator.revoke`, which explicitly marks every
still-open scope as *revoked*; scopes that were committed earlier -- e.g.
independent sections that were fully read before the failure -- stay
confirmed.

Example::

    import ijson
    from ijson.scoped import ScopedAggregator

    aggregator = ScopedAggregator(scope_prefix='profiles.item')
    try:
        for prefix, event, value in ijson.parse(source, buf_size=1024):
            committed = aggregator.feed(prefix, event, value)
            if committed is not None:
                publish(committed.value)      # final stats for one profile
            else:
                show(aggregator.tentative)    # partial, in-progress stats
    except ijson.IncompleteJSONError:
        for record in aggregator.revoke():
            discard(record.value)             # these stats never completed
'''
import enum


class ScopeStatus(enum.Enum):
    '''Lifecycle of a single aggregation scope.'''
    OPEN = 'open'
    COMMITTED = 'committed'
    REVOKED = 'revoked'


class ScopeRecord:
    '''
    The state of one aggregation scope.

    ``prefix`` is the event prefix at which the scope's container started,
    ``depth`` is the number of scopes that were open underneath it when it
    was created, ``value`` is the current accumulator and ``status`` is a
    :class:`ScopeStatus` member. Records handed out through
    :attr:`ScopedAggregator.tentative` are live: their ``value`` keeps being
    updated as more events are fed in, until the scope is committed or
    revoked.
    '''

    __slots__ = ('prefix', 'depth', 'value', 'status')

    def __init__(self, prefix, depth, value):
        self.prefix = prefix
        self.depth = depth
        self.value = value
        self.status = ScopeStatus.OPEN

    def __repr__(self):
        return 'ScopeRecord(prefix=%r, depth=%r, value=%r, status=%s)' % (
            self.prefix, self.depth, self.value, self.status.value,
        )


class StatsReducer:
    '''
    Ready-made reducer computing ``count``/``sum``/``min``/``max`` over all
    numeric scalar values found inside a scope.

    The accumulator is a plain dict. When a child scope commits, its stats
    are merged into the parent's, so enclosing scopes aggregate their whole
    subtree.
    '''

    def initial(self):
        return {'count': 0, 'sum': 0, 'min': None, 'max': None}

    def add_event(self, acc, prefix, event, value):
        if event != 'number':
            return
        acc['count'] += 1
        acc['sum'] += value
        acc['min'] = value if acc['min'] is None else min(acc['min'], value)
        acc['max'] = value if acc['max'] is None else max(acc['max'], value)

    def add_child(self, acc, child_value):
        acc['count'] += child_value['count']
        acc['sum'] += child_value['sum']
        if child_value['min'] is not None:
            acc['min'] = (
                child_value['min'] if acc['min'] is None
                else min(acc['min'], child_value['min'])
            )
        if child_value['max'] is not None:
            acc['max'] = (
                child_value['max'] if acc['max'] is None
                else max(acc['max'], child_value['max'])
            )


class ScopedAggregator:
    '''
    Folds ``(prefix, event, value)`` parse events into scoped aggregations.

    ``reducer`` is an object with three methods: ``initial()`` returning a
    fresh accumulator, ``add_event(acc, prefix, event, value)`` folding one
    scalar event into an accumulator, and ``add_child(acc, child_value)``
    merging the value of a committed child scope into its parent. It defaults
    to :class:`StatsReducer`.

    ``scope_prefix`` selects which containers open a scope: it can be a
    prefix string, a callable taking the container's prefix, or ``None``
    (the default) to track every container, including the root. Scalar events
    are always folded into the innermost open scope; events outside any scope
    are ignored.
    '''

    def __init__(self, reducer=None, scope_prefix=None):
        self.reducer = reducer or StatsReducer()
        if scope_prefix is None or callable(scope_prefix):
            self._scope_match = scope_prefix
        else:
            self._scope_match = lambda prefix: prefix == scope_prefix
        self._open = []
        self.committed = []
        self.revoked = []

    @property
    def tentative(self):
        '''
        Live records of the currently open scopes, outermost first. Their
        values are tentative: they keep changing as more events are fed and
        are only final once the scope is committed.
        '''
        return tuple(self._open)

    def feed(self, prefix, event, value):
        '''
        Fold one parse event into the aggregator. Returns the committed
        :class:`ScopeRecord` if the event closed a scope, ``None`` otherwise.
        '''
        if event == 'start_map' or event == 'start_array':
            if self._scope_match is None or self._scope_match(prefix):
                record = ScopeRecord(
                    prefix, len(self._open), self.reducer.initial()
                )
                self._open.append(record)
        elif event == 'end_map' or event == 'end_array':
            if self._open and self._open[-1].prefix == prefix:
                record = self._open.pop()
                record.status = ScopeStatus.COMMITTED
                self.committed.append(record)
                if self._open:
                    self.reducer.add_child(self._open[-1].value, record.value)
                return record
        elif event == 'map_key':
            pass
        elif self._open:
            self.reducer.add_event(self._open[-1].value, prefix, event, value)
        return None

    def revoke(self):
        '''
        Mark every still-open scope as revoked, returning their records
        (innermost first). Meant to be called when the underlying parse
        fails, so that tentative values are explicitly invalidated instead of
        being mistaken for final ones. Previously committed scopes are not
        affected, and the aggregator can keep being used afterwards.
        '''
        revoked = []
        while self._open:
            record = self._open.pop()
            record.status = ScopeStatus.REVOKED
            revoked.append(record)
        self.revoked.extend(revoked)
        return revoked
