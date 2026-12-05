'''
Runtime type observation over streaming JSON parse events.

This module implements a *type observer*: an incremental interface on top of
ijson's push parser that watches the parse events as they are produced and
keeps track of the set of JSON types seen at declared *observation scopes*,
without ever building the whole document as Python objects. It is meant for
validation-style workloads -- for instance checking a vendor's data feed to
find out which records upgraded the type of a field -- where the input is too
big (or too untrusted) to be loaded into memory.

Scopes are declared with ijson-style prefixes, where ``item`` matches any
array element, so a single declaration covers nested arrays and repeated
fields alike::

    import ijson.typewatch

    observer = ijson.typewatch.TypeObserver()
    observer.declare('devices.item.firmware')
    observer.declare('devices.item.serial', track_missing=True)
    for chunk in stream:
        observer.feed(chunk)   # any chunk size, including byte-at-a-time
    report = observer.close()

    for widening in report.widenings:
        print(widening.scope, widening.previous, '->', widening.incoming,
              'at', widening.path)

Whenever a value shows up whose type is not compatible with the candidates
observed so far in a scope, a :class:``TypeWidening`` is recorded carrying the
original candidates, the incoming type and the exact location (concrete path
with array indexes, plus the ordinal of the triggering event) that caused the
widening. Integer and decimal observations merge into the ``number``
candidate; everything else accumulates.

Because the observer is fed through ijson's incremental lexer, only values
that are actually closed by the input can change the verdict: a number cut in
the middle of its fraction (say the stream stops right after ``3.``) produces
no observation until the rest of the token arrives, and feeding the same
document in one big block or one byte at a time yields the same final report.
'''

from typing import NamedTuple

import ijson
from ijson import common

__all__ = [
    'MissingValue',
    'ObservationReport',
    'Scope',
    'ScopeReport',
    'TypeObserver',
    'TypeWidening',
    'observe',
]

#: Type tag observed for JSON ``null`` values.
NULL = 'null'
#: Type tag observed for JSON ``true``/``false`` values.
BOOLEAN = 'boolean'
#: Type tag observed for JSON numbers without a fractional part.
INTEGER = 'integer'
#: Type tag observed for JSON numbers with a fractional part or exponent.
DECIMAL = 'decimal'
#: Candidate used when a scope observed both integers and decimals.
NUMBER = 'number'
#: Type tag observed for JSON strings.
STRING = 'string'
#: Type tag observed for JSON objects.
MAP = 'map'
#: Type tag observed for JSON arrays.
ARRAY = 'array'

_EVENT_TAGS = {
    'null': NULL,
    'boolean': BOOLEAN,
    'string': STRING,
    'start_map': MAP,
    'start_array': ARRAY,
}

_NUMERIC = (INTEGER, DECIMAL)


class TypeWidening(NamedTuple):
    '''
    Records that a scope's set of type candidates had to be widened.

    ``scope`` is the declared scope pattern, ``previous`` the frozenset of
    candidate type tags before the widening, ``incoming`` the type tag of the
    value that did not fit, and ``candidates`` the resulting candidate set.
    ``path`` is the concrete location of the triggering value with array
    indexes (e.g. ``devices[2].firmware``) and ``event_index`` the ordinal of
    the triggering parse event in the observed stream.
    '''
    scope: str
    previous: frozenset
    incoming: str
    candidates: frozenset
    path: str
    event_index: int


class MissingValue(NamedTuple):
    '''
    Records that a key tracked with ``track_missing=True`` was absent when
    the map holding it closed. ``path`` is the concrete location of the
    record (map) that lacked the key, e.g. ``devices[1]``.
    '''
    scope: str
    path: str
    event_index: int


class ScopeReport(NamedTuple):
    '''
    Immutable snapshot of a single observation scope: its declared
    ``pattern``, final type ``candidates``, number of observed values, and
    the ``widenings``/``missing`` records collected for it.
    '''
    pattern: str
    candidates: frozenset
    observations: int
    widenings: tuple
    missing: tuple


class ObservationReport(NamedTuple):
    '''
    Immutable snapshot of an observer's state. ``scopes`` holds one
    :class:``ScopeReport`` per declared scope, ``widenings`` and ``missing``
    aggregate those records across all scopes in stream order. Reports are
    comparable: two runs over equivalent input produce equal reports.
    '''
    scopes: tuple
    widenings: tuple
    missing: tuple

    @property
    def widened_scopes(self):
        '''Patterns of the scopes that widened at least once, in order.'''
        seen = []
        for widening in self.widenings:
            if widening.scope not in seen:
                seen.append(widening.scope)
        return tuple(seen)


class Scope:
    '''
    A declared observation scope.

    Created via :meth:``TypeObserver.declare``. ``candidates`` is the current
    frozenset of observed type tags; ``observations`` counts the values seen
    so far; ``widenings`` and ``missing`` collect this scope's records as the
    observation proceeds.
    '''

    def __init__(self, pattern, track_missing=False):
        self.pattern = pattern
        self.segments = _parse_pattern(pattern)
        self.track_missing = track_missing
        self.candidates = frozenset()
        self.observations = 0
        self.widenings = []
        self.missing = []

    def __repr__(self):
        return 'Scope(%r, candidates=%r, observations=%r)' % (
            self.pattern, self.candidates, self.observations)


def _parse_pattern(pattern):
    if not pattern:
        return ()
    return tuple(pattern.split('.'))


def _matches(pattern_segments, path_segments):
    if len(pattern_segments) != len(path_segments):
        return False
    for pattern_segment, path_segment in zip(pattern_segments, path_segments):
        if pattern_segment == path_segment:
            continue
        if pattern_segment == 'item' and isinstance(path_segment, int):
            continue
        return False
    return True


def _format_path(path_segments):
    parts = []
    for segment in path_segments:
        if isinstance(segment, int):
            parts.append('[%d]' % segment)
        else:
            if parts:
                parts.append('.')
            parts.append(segment)
    return ''.join(parts)


def _normalize(tags):
    tags = set(tags)
    if INTEGER in tags and DECIMAL in tags:
        tags.discard(INTEGER)
        tags.discard(DECIMAL)
        tags.add(NUMBER)
    return frozenset(tags)


def _compatible(candidates, tag):
    if not candidates or tag in candidates:
        return True
    return tag in _NUMERIC and NUMBER in candidates


def _number_tag(value):
    return INTEGER if isinstance(value, int) else DECIMAL


class _Frame:
    '''Book-keeping for one open map or array in the observed stream.'''

    __slots__ = (
        'is_map', 'path', 'pending_key', 'seen_keys', 'expectations',
        'next_index',
    )

    def __init__(self, is_map, path):
        self.is_map = is_map
        self.path = path
        self.pending_key = None
        self.seen_keys = set()
        self.expectations = []
        self.next_index = 0


class TypeObserver:
    '''
    Observes the runtime types of a JSON stream at declared scopes.

    Parameters:

    - ``backend``: an ijson backend module or name; defaults to the backend
      ijson itself resolved at import time.
    - ``**config``: extra keyword arguments for the backend's
      ``basic_parse_coro`` (e.g. ``use_float=True``).

    Bytes are pushed in with :meth:``feed`` (any chunking works, including
    byte-at-a-time) and the observation is finalized with :meth:``close``.
    Alternatively, parse events can be pushed directly with :meth:``event``
    (or :meth:``send``, which also accepts ``(prefix, event, value)`` tuples),
    making the observer usable as the target of ``ijson.basic_parse_coro``
    or ``ijson.parse_coro``. The current verdict is available at any time
    through :meth:``report``; only values actually closed by the input ever
    affect it.
    '''

    def __init__(self, backend=None, **config):
        if backend is None:
            backend = ijson.backend
        if isinstance(backend, str):
            backend = ijson.get_backend(backend)
        self._backend = backend
        self._config = config
        self._coro = None
        self._closed = False
        self._scopes = []
        self._missing_scopes = []
        self._widenings = []
        self._missing = []
        self._stack = []
        self._event_index = 0

    def declare(self, pattern, *, track_missing=False):
        '''
        Declares a comparable observation scope and returns its handle.

        ``pattern`` is an ijson-style prefix: dot-separated map keys with
        ``item`` standing for any array element, so nested arrays and
        repeated fields are covered by a single declaration. The empty
        pattern matches the root value. With ``track_missing=True`` the
        pattern must end in a map key; every time the map holding the key
        closes without having produced it, a :class:``MissingValue`` is
        recorded for the scope.
        '''
        if self._closed:
            raise RuntimeError('cannot declare scopes on a closed observer')
        scope = Scope(pattern, track_missing=track_missing)
        if track_missing and (
                not scope.segments or scope.segments[-1] == 'item'):
            raise ValueError(
                'track_missing requires a scope ending in a map key: %r'
                % (pattern,))
        self._scopes.append(scope)
        if track_missing:
            self._missing_scopes.append(scope)
        return scope

    @property
    def scopes(self):
        '''The declared scopes, in declaration order.'''
        return tuple(self._scopes)

    @property
    def widenings(self):
        '''All type widenings recorded so far, in stream order.'''
        return tuple(self._widenings)

    @property
    def missing(self):
        '''All missing-value records collected so far, in stream order.'''
        return tuple(self._missing)

    def feed(self, data):
        '''
        Feeds a chunk of raw JSON input (``bytes`` or ``str``) into the
        observer and returns it, so calls can be chained. Empty chunks are
        ignored. Incomplete tokens at the chunk boundary (e.g. a number cut
        inside its fraction) produce no events until completed by later
        chunks.
        '''
        if self._closed:
            raise RuntimeError('cannot feed a closed observer')
        if not data:
            return self
        if isinstance(data, str):
            data = data.encode('utf-8')
        if self._coro is None:
            self._coro = self._backend.basic_parse_coro(self, **self._config)
        self._coro.send(data)
        return self

    def event(self, event, value):
        '''
        Pushes a single ``(event, value)`` pair as produced by
        ``ijson.basic_parse`` directly into the observer.
        '''
        if self._closed:
            raise RuntimeError('cannot send events to a closed observer')
        index = self._event_index
        self._event_index += 1
        if event == 'map_key':
            top = self._stack[-1]
            top.pending_key = value
            top.seen_keys.add(value)
        elif event == 'start_map' or event == 'start_array':
            path = self._value_path()
            self._observe(_EVENT_TAGS[event], path, index)
            frame = _Frame(event == 'start_map', path)
            if frame.is_map:
                self._expect_keys(frame)
            self._stack.append(frame)
        elif event == 'end_map' or event == 'end_array':
            frame = self._stack.pop()
            if frame.is_map:
                self._close_map(frame, index)
        else:
            tag = _number_tag(value) if event == 'number' else _EVENT_TAGS[event]
            self._observe(tag, self._value_path(), index)

    def send(self, event):
        '''
        Accepts parse events sent by ijson's coroutine pipelines, either as
        ``(event, value)`` (``basic_parse_coro``) or ``(prefix, event,
        value)`` (``parse_coro``) tuples.
        '''
        if len(event) == 3:
            _, event, value = event
        else:
            event, value = event
        self.event(event, value)

    def close(self):
        '''
        Finishes the observation and returns the final
        :class:``ObservationReport``. Raises ``ijson.JSONError`` (including
        ``ijson.IncompleteJSONError``) if the fed input was truncated or
        malformed; values not closed by the input leave no trace in the
        report.
        '''
        if not self._closed:
            coro, self._coro = self._coro, None
            if coro is not None:
                try:
                    coro.close()
                finally:
                    self._closed = True
            else:
                self._closed = True
        return self.report()

    def report(self):
        '''Returns an :class:``ObservationReport`` snapshot of the current state.'''
        return ObservationReport(
            scopes=tuple(
                ScopeReport(
                    pattern=scope.pattern,
                    candidates=scope.candidates,
                    observations=scope.observations,
                    widenings=tuple(scope.widenings),
                    missing=tuple(scope.missing),
                )
                for scope in self._scopes
            ),
            widenings=tuple(self._widenings),
            missing=tuple(self._missing),
        )

    def _value_path(self):
        if not self._stack:
            return ()
        top = self._stack[-1]
        if top.is_map:
            segment = top.pending_key
            top.pending_key = None
        else:
            segment = top.next_index
            top.next_index += 1
        return top.path + (segment,)

    def _expect_keys(self, frame):
        for scope in self._missing_scopes:
            if _matches(scope.segments[:-1], frame.path):
                frame.expectations.append((scope, scope.segments[-1]))

    def _close_map(self, frame, index):
        for scope, key in frame.expectations:
            if key not in frame.seen_keys:
                record = MissingValue(
                    scope=scope.pattern,
                    path=_format_path(frame.path),
                    event_index=index,
                )
                scope.missing.append(record)
                self._missing.append(record)

    def _observe(self, tag, path, index):
        for scope in self._scopes:
            if _matches(scope.segments, path):
                self._record(scope, tag, path, index)

    def _record(self, scope, tag, path, index):
        scope.observations += 1
        if not scope.candidates:
            scope.candidates = frozenset((tag,))
            return
        if _compatible(scope.candidates, tag):
            return
        candidates = _normalize(scope.candidates | {tag})
        widening = TypeWidening(
            scope=scope.pattern,
            previous=scope.candidates,
            incoming=tag,
            candidates=candidates,
            path=_format_path(path),
            event_index=index,
        )
        scope.candidates = candidates
        scope.widenings.append(widening)
        self._widenings.append(widening)


def observe(source, scopes=(), backend=None, buf_size=64 * 1024, **config):
    '''
    One-shot observation: declares the given ``scopes`` (pattern strings,
    ``(pattern, track_missing)`` pairs or ``declare()`` keyword dicts), feeds
    ``source`` (bytes, str, a file-like object or an iterable of chunks) into
    a :class:``TypeObserver`` and returns the final
    :class:``ObservationReport``.
    '''
    observer = TypeObserver(backend=backend, **config)
    for spec in scopes:
        if isinstance(spec, str):
            observer.declare(spec)
        elif isinstance(spec, dict):
            observer.declare(**spec)
        else:
            pattern, track_missing = spec
            observer.declare(pattern, track_missing=track_missing)
    if isinstance(source, (bytes, str)):
        observer.feed(source)
    elif common.is_file(source):
        while True:
            data = source.read(buf_size)
            if not data:
                break
            observer.feed(data)
    else:
        for chunk in source:
            observer.feed(chunk)
    return observer.close()
