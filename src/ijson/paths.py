'''Structured paths for unambiguous JSON location selection.

Display prefixes produced by :func:`ijson.parse` are convenient for humans,
but they are lossy: a map key containing a dot (``"a.b"``) and a nested
member (``{"a": {"b": ...}}``) both become ``a.b``, and a map key called
``item`` is indistinguishable from an array index.  This module defines a
small, explicit path vocabulary that keeps those cases separate.

The three kinds of path components are:

``Key(name)``
    An exact member name of a JSON object.

``Index(index)``
    An exact zero-based index into a JSON array.

``Member()`` / ``MEMBER``
    A wildcard matching any one member of a JSON object.  It never matches an
    array index.

Paths are sequences of those components.  They are deliberately independent
of the legacy display prefix; the display prefix is still available for
diagnostics and backwards compatibility, but authorization decisions must use
the structured path.
'''

from __future__ import annotations


class PathError(ValueError):
    '''Raised when a path cannot be interpreted unambiguously.'''


class Key(str):
    '''An exact JSON object member name.'''

    kind = 'key'

    @property
    def name(self):
        return str(self)

    def __repr__(self):
        return 'Key(%r)' % str(self)


class Index(int):
    '''An exact, zero-based JSON array index.'''

    kind = 'index'

    def __new__(cls, value):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError('array index must be an integer')
        if value < 0:
            raise ValueError('array index must be non-negative')
        return super().__new__(cls, value)

    @property
    def index(self):
        return int(self)

    def __repr__(self):
        return 'Index(%d)' % int(self)


class Member(str):
    '''Wildcard matching exactly one member of a JSON object.'''

    kind = 'member'

    def __new__(cls, value='*'):
        return super().__new__(cls, value)

    def __call__(self):
        return self

    @property
    def name(self):
        return '*'

    def __repr__(self):
        return 'Member()'


MEMBER = Member()
WILDCARD = MEMBER


class _DisplayItem:
    '''Internal marker for the ambiguous ``item`` part of a display prefix.'''

    kind = 'display_item'

    def __str__(self):
        return 'item'

    def __repr__(self):
        return 'DisplayItem()'


DISPLAY_ITEM = _DisplayItem()

# Friendly aliases for code that prefers more explicit names.
MapKey = Key
ArrayIndex = Index
MemberWildcard = Member
PathKey = Key
PathIndex = Index
PathMember = Member
PathSegment = (Key, Index, Member)
Wildcard = Member


def key(name):
    '''Create a :class:`Key` path component.'''
    return Key(name)


def index(value):
    '''Create an :class:`Index` path component.'''
    return Index(value)


def member():
    '''Return the member wildcard path component.'''
    return MEMBER


def wildcard():
    '''Return the member wildcard path component.'''
    return MEMBER


_SEGMENT_KINDS = {
    'key': Key,
    'map': Key,
    'map_key': Key,
    'member_key': Key,
    'property': Key,
    'index': Index,
    'array': Index,
    'array_index': Index,
    'item': Index,
    'member': Member,
    'member_wildcard': Member,
    'wildcard': Member,
    'any': Member,
    'any_member': Member,
}

_TAGGED_KINDS = frozenset(_SEGMENT_KINDS)


def _is_tagged_segment(value):
    return (
        isinstance(value, (tuple, list)) and
        len(value) == 2 and
        type(value[0]) is str and
        value[0] in _TAGGED_KINDS
    )


def as_segment(value):
    '''Normalize a path component into ``Key``, ``Index`` or ``Member``.'''
    if isinstance(value, (Key, Index, Member, _DisplayItem)):
        return value
    if value is None or value is Ellipsis:
        return MEMBER
    if isinstance(value, str):
        return MEMBER if value == '*' else Key(value)
    if isinstance(value, bool):
        raise TypeError('booleans are not valid path components')
    if isinstance(value, int):
        return Index(value)
    if isinstance(value, dict):
        kind = value.get('kind', value.get('type'))
        if kind in _SEGMENT_KINDS:
            if _SEGMENT_KINDS[kind] is Member:
                return MEMBER
            if 'value' in value:
                payload = value['value']
            elif 'name' in value:
                payload = value['name']
            elif 'index' in value:
                payload = value['index']
            else:
                raise TypeError('missing value in path component: %r' % (value,))
            return _SEGMENT_KINDS[kind](payload)
        # Also accept compact one-key mappings such as {'key': 'a'}.
        for compact, component in (
            ('key', Key), ('map_key', Key), ('index', Index),
            ('member', Member), ('wildcard', Member),
        ):
            if compact in value:
                if component is Member:
                    return MEMBER
                return component(value[compact])
    if _is_tagged_segment(value):
        kind, payload = value
        component = _SEGMENT_KINDS[kind]
        if component is Member:
            return MEMBER
        return component(payload)
    raise TypeError('invalid structured path component: %r' % (value,))


def display_prefix(steps):
    '''Render structured steps using ijson's legacy display-prefix rules.'''
    return '.'.join(
        'item' if isinstance(step, (Index, _DisplayItem)) else str(step)
        for step in steps
    )


class _StepFactory:
    '''Descriptor usable both as ``Path.key(...)`` and ``path.key(...)``.'''

    def __init__(self, component):
        self.component = component

    def __get__(self, instance, owner):
        def build(*args):
            if self.component is Member:
                step = MEMBER
            else:
                step = self.component(*args)
            if instance is None:
                return owner(step)
            return instance.append(step)
        return build


class Path:
    '''An unambiguous location inside a JSON document.

    ``Path`` objects can be built from explicit components::

        Path.key('a.b').index(0).key('')
        Path('a.b', 0, '')
        Path(('key', 'a.b'), ('index', 0), ('key', ''))

    Raw strings are exact map keys (except ``'*'``), raw integers are array
    indices, and ``None``/``...``/``'*'``/``Member()`` components are member
    wildcards.  Use ``Key('*')`` when a literal ``'*'`` member name is needed.
    A string passed to :meth:`from_display` is marked as display-derived and is
    rejected by safe selectors, because it cannot distinguish dots and
    ``item`` from structure.
    '''

    __slots__ = ('steps', 'source')

    def __init__(self, *steps, source='structured'):
        if len(steps) == 1 and isinstance(steps[0], Path):
            other = steps[0]
            steps = other.steps
            if source == 'structured':
                source = other.source
        elif len(steps) == 1 and isinstance(steps[0], (list, tuple)) \
                and not _is_tagged_segment(steps[0]):
            steps = tuple(steps[0])
        self.steps = tuple(as_segment(step) for step in steps)
        self.source = source

    key = _StepFactory(Key)
    index = _StepFactory(Index)
    member = _StepFactory(Member)
    wildcard = _StepFactory(Member)

    @classmethod
    def from_display(cls, prefix):
        '''Build a *display-derived* path from a legacy prefix string.

        This conversion is inherently ambiguous and is therefore only useful
        for display/diagnostics.  Safe selectors reject paths created this
        way unless the caller explicitly opts into legacy matching.
        '''
        if not isinstance(prefix, str):
            raise TypeError('display prefix must be a string')
        steps = []
        if prefix:
            for part in prefix.split('.'):
                steps.append(DISPLAY_ITEM if part == 'item' else Key(part))
        return cls(*steps, source='display')

    from_prefix = from_display

    @property
    def is_structured(self):
        return self.source != 'display'

    @property
    def display_prefix(self):
        return display_prefix(self.steps)

    def append(self, *steps):
        return Path(*(self.steps + tuple(as_segment(step) for step in steps)),
                    source=self.source)

    def as_tuple(self, tagged=False):
        if not tagged:
            return tuple(self.steps)
        return tuple(
            (step.kind,
             None if isinstance(step, (Member, _DisplayItem)) else step)
            for step in self.steps
        )

    def __iter__(self):
        return iter(self.steps)

    def __len__(self):
        return len(self.steps)

    def __getitem__(self, item):
        return self.steps[item]

    def __bool__(self):
        return bool(self.steps)

    def __eq__(self, other):
        if isinstance(other, Path):
            return self.steps == other.steps
        try:
            other = Path(other)
        except (TypeError, ValueError):
            return NotImplemented
        return self.steps == other.steps

    def __hash__(self):
        return hash(self.steps)

    def __repr__(self):
        return 'Path(%s)' % ', '.join(repr(step) for step in self.steps)


def path(*steps, **kwargs):
    '''Convenience constructor for :class:`Path`.'''
    return Path(*steps, **kwargs)


def coerce_path(value, *, allow_display=False, what='path'):
    '''Validate and normalize an authorization path.

    Strings are intentionally rejected: using a display prefix for an
    authorization decision is the ambiguity this module exists to remove.
    '''
    if value is None:
        raise PathError('%s is required' % what)
    if isinstance(value, (Key, Index, Member)):
        result = Path(value)
    elif isinstance(value, Path):
        result = value
    elif isinstance(value, str):
        raise PathError(
            '%s must be a structured path, not a display prefix %r; '
            'use Key/Index/Member components' % (what, value)
        )
    else:
        try:
            result = Path(value)
        except (TypeError, ValueError) as exc:
            raise PathError('invalid %s: %s' % (what, exc)) from exc
    if result.source == 'display' and not allow_display:
        raise PathError(
            '%s was derived from a display prefix and cannot be used for '
            'authorization' % what
        )
    return result


def matches(pattern, location):
    '''Return whether a concrete structured location matches ``pattern``.'''
    if not isinstance(pattern, Path):
        pattern = coerce_path(pattern)
    if not isinstance(location, Path):
        location = Path(location)
    if len(pattern.steps) != len(location.steps):
        return False
    for expected, actual in zip(pattern.steps, location.steps):
        if isinstance(expected, Key):
            if not isinstance(actual, Key) or str(expected) != str(actual):
                return False
        elif isinstance(expected, Index):
            if not isinstance(actual, Index) or int(expected) != int(actual):
                return False
        elif isinstance(expected, Member):
            if not isinstance(actual, Key):
                return False
        elif isinstance(expected, _DisplayItem):
            if not (isinstance(actual, Index) or
                    (isinstance(actual, Key) and str(actual) == 'item')):
                return False
        else:  # pragma: no cover - as_segment guarantees a known type
            return False
    return True


class LocationEvidence(dict):
    '''Per-event location record used by safe selectors.

    The object is a normal mapping (handy for JSON logging) and also exposes
    attributes and positional access for convenient assertions::

        record['path'] is record.path is record[0]
    '''

    _fields = ('path', 'display_prefix', 'event', 'value', 'matched')

    def __init__(self, path, display_prefix, event, value, matched):
        super().__init__(
            path=path,
            structured_path=path,
            location=path,
            display_prefix=display_prefix,
            prefix=display_prefix,
            event=event,
            value=value,
            matched=matched,
            authorized=matched,
            allowed=matched,
        )

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    def __getitem__(self, item):
        if isinstance(item, int):
            return self.as_tuple()[item]
        return super().__getitem__(item)

    def as_tuple(self):
        return (self.path, self.display_prefix, self.event,
                self.value, self.matched)


class _Frame:
    __slots__ = ('is_map', 'path', 'key', 'index')

    def __init__(self, is_map, path):
        self.is_map = is_map
        self.path = path
        self.key = None
        self.index = 0


class StructuredParser:
    '''Turns ``basic_parse`` events into structured-location events.

    The parser tracks container kinds itself rather than trying to reverse
    engineer them from a display prefix, so keys containing dots, keys called
    ``item`` and empty keys all remain unambiguous.
    '''

    def __init__(self):
        self.stack = []

    def _value_path(self):
        if not self.stack:
            return Path()
        frame = self.stack[-1]
        if frame.is_map:
            if frame.key is None:
                raise ValueError('map value event without a preceding map_key')
            return Path(frame.path.steps + (Key(frame.key),),
                        source=frame.path.source)
        return Path(frame.path.steps + (Index(frame.index),),
                    source=frame.path.source)

    def _complete_value(self):
        if not self.stack:
            return
        frame = self.stack[-1]
        if frame.is_map:
            frame.key = None
        else:
            frame.index += 1

    def process(self, event, value):
        if event == 'map_key':
            if not self.stack or not self.stack[-1].is_map:
                raise ValueError('map_key event outside of a map')
            frame = self.stack[-1]
            path = frame.path
            frame.key = str(value)
            return path, event, value

        if event in ('start_map', 'start_array'):
            path = self._value_path()
            self.stack.append(_Frame(event == 'start_map', path))
            return path, event, value

        if event in ('end_map', 'end_array'):
            if not self.stack:
                raise ValueError('%s event without an open container' % event)
            frame = self.stack.pop()
            self._complete_value()
            return frame.path, event, value

        path = self._value_path()
        self._complete_value()
        return path, event, value
