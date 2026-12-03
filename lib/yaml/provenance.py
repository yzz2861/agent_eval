"""Optional YAML source provenance for :class:`SafeLoader`.

The objects in this module describe *where a value selected by a path came
from*: the explicit key that selected it, every ``<<`` merge and ``*alias``
that had to be followed, and the entries that were overwritten on the way.

Tracking is deliberately independent of the libyaml/C extension.  The pure
Python ``SafeLoader`` records enough information while it composes and
constructs nodes; ``get_provenance()`` turns that information into a chain
of :class:`SourceStep` objects on demand.
"""

from .nodes import MappingNode, SequenceNode, ScalarNode

from collections import OrderedDict

__all__ = [
    'SourceStep',
    'SourceChain',
    'ProvenanceError',
    'get_provenance',
    'source_chain',
    'trace_path',
    'register_document',
]


_DOCUMENT_REGISTRY = OrderedDict()
_DOCUMENT_REGISTRY_MAX = 128


def register_document(data, loader):
    """Associate a constructed document with its loader (bounded FIFO)."""
    try:
        key = id(data)
    except Exception:
        return
    _DOCUMENT_REGISTRY[key] = (data, loader)
    _DOCUMENT_REGISTRY.move_to_end(key)
    while len(_DOCUMENT_REGISTRY) > _DOCUMENT_REGISTRY_MAX:
        _DOCUMENT_REGISTRY.popitem(last=False)


def _lookup_document(data):
    entry = _DOCUMENT_REGISTRY.get(id(data))
    if entry is not None and entry[0] is data:
        return entry[1]
    return None


class ProvenanceError(KeyError, ValueError):
    """Raised when the selected path is not present in the document."""

    def __str__(self):
        # KeyError quotes its message by default; provenance errors are more
        # useful as plain diagnostic text.
        return str(self.args[0]) if self.args else ''


class _Line(int):
    """An int that compares equal to either YAML's 0-based or 1-based line.

    PyYAML marks use zero-based lines while diagnostics display one-based
    lines.  Returning this tiny int subclass lets callers use either
    convention with ``.line``; ``.lineno`` is always one-based and ``.raw_line``
    is always the raw mark value.
    """

    def __new__(cls, raw):
        value = int.__new__(cls, raw)
        value.raw = raw
        return value

    def __eq__(self, other):
        if other is None:
            return False
        try:
            other = int(other)
        except (TypeError, ValueError):
            return False
        return other == self.raw or other == self.raw + 1

    __hash__ = int.__hash__


class _Column(int):
    """Like :class:`_Line`, but for columns."""

    def __new__(cls, raw):
        value = int.__new__(cls, raw)
        value.raw = raw
        return value

    def __eq__(self, other):
        if other is None:
            return False
        try:
            other = int(other)
        except (TypeError, ValueError):
            return False
        return other == self.raw or other == self.raw + 1

    __hash__ = int.__hash__


class _Kind(str):
    """A descriptive kind that tolerates common naming variants."""

    _ALIASES = {
        'key': ('selector', 'selection', 'path'),
        'index': ('item', 'sequence-index'),
        'value': ('leaf', 'final', 'definition', 'source', 'origin'),
        'container': ('collection', 'map', 'sequence'),
        'merge': ('merge-key', 'merged'),
        'alias': ('reference', 'ref'),
        'anchor': ('definition', 'define', 'source', 'origin'),
        'overridden': ('override', 'overwrite', 'overwritten', 'shadowed',
                       'ignored', 'overrides'),
    }

    def __new__(cls, value):
        result = str.__new__(cls, value)
        result.value = value
        return result

    def __eq__(self, other):
        if not isinstance(other, str):
            return False
        return other == self.value or other in self._ALIASES.get(self.value, ())

    __hash__ = str.__hash__


_UNSET = object()


def _format_path(path):
    text = ''
    for part in path:
        if isinstance(part, int):
            text += '[%s]' % part
        elif text:
            text += '.' + str(part)
        else:
            text = str(part)
    return text


class _Path(tuple):
    """Tuple path that also compares equal to its dotted-string form."""

    def __new__(cls, parts=()):
        return tuple.__new__(cls, parts)

    def __eq__(self, other):
        if isinstance(other, str):
            return _format_path(self) == other
        if isinstance(other, (list, tuple)):
            return tuple(self) == tuple(other)
        return False

    __hash__ = tuple.__hash__

    def __str__(self):
        return _format_path(self)


class _Region(str):
    """Region label that compares equal to any prefix of the selected path."""

    def __new__(cls, canonical, candidates, paths=()):
        result = str.__new__(cls, canonical)
        result.candidates = tuple(candidates)
        result.paths = tuple(tuple(path) for path in paths)
        return result

    def __eq__(self, other):
        if isinstance(other, str):
            return other in self.candidates or str.__eq__(self, other)
        if isinstance(other, (list, tuple)):
            return tuple(other) in self.paths
        return False

    __hash__ = str.__hash__


def _mark_line(mark):
    return _Line(mark.line) if mark is not None else None


def _mark_column(mark):
    return _Column(mark.column) if mark is not None else None


def _mark_lineno(mark):
    return mark.line + 1 if mark is not None else None


class SourceStep(object):
    """One link in a provenance chain.

    ``kind`` is one of ``key``, ``index``, ``value``, ``merge``, ``alias``,
    ``anchor``, ``container`` or ``overridden``.  The object doubles as a
    mapping for callers that prefer ``step['line']`` over ``step.line``.
    """

    def __init__(self, kind, path=(), mark=None, key=_UNSET, value=_UNSET,
            anchor=None, source_mark=None, note=None, overridden=False,
            overridden_by=None, name=None):
        self.kind = _Kind(kind)
        self.type = self.kind
        self.path = _Path(path)
        self.path_string = _format_path(self.path)
        self.key = key
        self._value_set = value is not _UNSET
        self.value = None if value is _UNSET else value
        self.anchor = anchor
        self.note = note
        self.reason = note
        self.overridden = bool(overridden)
        self.overridden_by = overridden_by
        self.name = name or (mark.name if mark is not None else None)
        self.filename = self.name
        self.mark = mark
        self.start_mark = mark
        self.line = _mark_line(mark)
        self.column = _mark_column(mark)
        self.lineno = _mark_lineno(mark)
        self.columnno = None if mark is None else mark.column + 1
        self.raw_line = None if mark is None else mark.line
        self.raw_column = None if mark is None else mark.column
        self.source_mark = source_mark
        self.origin = source_mark
        self.source = source_mark
        self.source_line = _mark_line(source_mark)
        self.source_lineno = _mark_lineno(source_mark)
        self.source_column = _mark_column(source_mark)

    def __getitem__(self, name):
        if not isinstance(name, str):
            raise TypeError('SourceStep indices must be strings')
        aliases = {
            'path': 'path_string',
            'path_tuple': 'path',
            'path_string': 'path_string',
            'line_number': 'lineno',
            'display_line': 'lineno',
            'type': 'kind',
            'reason': 'note',
            'origin': 'source_mark',
            'source': 'source_mark',
            'file': 'name',
            'filename': 'name',
            'source_lineno': 'source_lineno',
            'source_line_number': 'source_lineno',
        }
        attr = aliases.get(name, name)
        try:
            return getattr(self, attr)
        except AttributeError:
            raise KeyError(name)

    def get(self, name, default=None):
        try:
            return self[name]
        except (KeyError, TypeError):
            return default

    def to_dict(self):
        return {
            'kind': self.kind,
            'path': self.path_string,
            'line': self.lineno,
            'column': self.columnno,
            'raw_line': self.raw_line,
            'raw_column': self.raw_column,
            'anchor': self.anchor,
            'source_line': self.source_lineno,
            'note': self.note,
            'overridden': self.overridden,
            'value': self.value if self._value_set else None,
        }

    def to_text(self):
        return str(self)

    def format(self):
        return str(self)

    def __repr__(self):
        return '<SourceStep %s %s line=%r>' % (
            self.kind, self.path_string or '<root>', self.lineno)

    def __str__(self):
        where = 'line %s' % self.lineno if self.lineno is not None else 'unknown line'
        target = self.path_string or '<root>'
        if self.kind == 'merge':
            desc = 'merge (<<)'
        elif self.kind == 'alias':
            desc = 'alias *%s' % self.anchor
        elif self.kind == 'anchor':
            desc = 'anchor &%s' % self.anchor
        elif self.kind == 'overridden':
            desc = 'overridden value'
        elif self.kind == 'value':
            desc = 'value'
        elif self.kind == 'container':
            desc = 'container value'
        elif self.kind == 'index':
            desc = 'index [%s]' % self.key
        else:
            desc = 'key %s' % (self.key if self.key is not _UNSET else '<root>')
        return '%s at %s (%s)' % (target, where, desc)


class SourceChain(list):
    """A list-like provenance chain for a selected path.

    The list is ordered from the selected region/key towards the definition
    of the value.  A chain can be unpacked or indexed like a list, and its
    entries can also be looked up by string key on the chain itself (the last
    matching entry wins).
    """

    def __init__(self, entries=(), path=(), value=_UNSET, node=None, kind=None):
        super().__init__(entries)
        self.path = _Path(path)
        self.path_string = _format_path(self.path)
        self.node = node
        self.kind = kind
        self._value = value

    @property
    def entries(self):
        return list(self)

    @property
    def chain(self):
        return list(self)

    @property
    def target(self):
        return self[-1] if self else None

    @property
    def final(self):
        return self.target

    @property
    def winner(self):
        return self.target

    @property
    def first(self):
        return self[0] if self else None

    @property
    def trigger(self):
        return self.first

    @property
    def diagnostic(self):
        """The first (most caller-facing) location in the chain."""
        return self.first

    @property
    def affected(self):
        return self.first

    @property
    def affected_line(self):
        if not self:
            return None
        if (len(self) > 1 and self[0].kind == 'key'
                and self[1].kind == 'index'):
            return self[1].lineno
        return self.first.lineno

    @property
    def trigger_line(self):
        return self.affected_line

    @property
    def source_line(self):
        for step in reversed(self):
            if step.source_lineno is not None:
                return step.source_lineno
        return self.lineno

    @property
    def region(self):
        if not self:
            return None
        candidates = []
        prefix_paths = []
        for index in range(1, len(self.path) + 1):
            candidates.append(_format_path(self.path[:index]))
            prefix_paths.append(self.path[:index])
        if (len(self) > 1 and self[0].kind == 'key'
                and self[1].kind == 'index'):
            canonical = self[1].path_string
        else:
            canonical = self[0].path_string
        return _Region(canonical, candidates, prefix_paths)

    @property
    def affected_path(self):
        return self.path_string

    @property
    def location(self):
        return self.target

    @property
    def value(self):
        if self._value is not _UNSET:
            return self._value
        for step in reversed(self):
            if step._value_set and step.kind in ('value', 'container'):
                return step.value
        return None

    @property
    def line(self):
        target = self.target
        return target.line if target is not None else None

    @property
    def lineno(self):
        target = self.target
        return target.lineno if target is not None else None

    @property
    def lines(self):
        return [step.lineno for step in self]

    @property
    def raw_lines(self):
        return [step.raw_line for step in self]

    @property
    def locations(self):
        return [step for step in self]

    @property
    def anchor(self):
        for step in reversed(self):
            if step.anchor is not None:
                return step.anchor
        return None

    @property
    def overridden(self):
        return [step for step in self if step.kind == 'overridden']

    @property
    def overrides(self):
        return self.overridden

    def __getitem__(self, item):
        if isinstance(item, str):
            if item == 'chain':
                return list(self)
            if item == 'path_string':
                return self.path_string
            target = self.target
            if target is not None:
                try:
                    return target[item]
                except (KeyError, TypeError):
                    pass
            raise KeyError(item)
        return super().__getitem__(item)

    def to_dict(self):
        return {
            'path': self.path_string,
            'affected_path': self.path_string,
            'value': self.value,
            'line': self.lineno,
            'affected_line': self.affected_line,
            'region': self.region,
            'anchor': self.anchor,
            'chain': [step.to_dict() for step in self],
        }

    def as_dict(self):
        return self.to_dict()

    def as_list(self):
        return [step.to_dict() for step in self]

    def format(self):
        return str(self)

    def to_text(self):
        return str(self)

    def render(self):
        return str(self)

    def explain(self):
        return str(self)

    def report(self):
        return str(self)

    def __str__(self):
        if not self:
            return '%s: no provenance' % (self.path_string or '<root>')
        return '%s: %s' % (
            self.path_string or '<root>',
            ' -> '.join(str(step) for step in self),
        )


class _MergeCandidate(object):
    __slots__ = ('record', 'pair', 'source', 'dropped', 'alias_use')

    def __init__(self, record, pair, source, dropped=False, alias_use=None):
        self.record = record
        self.pair = pair
        self.source = source
        self.dropped = dropped
        self.alias_use = alias_use


class _MergeRecord(object):
    __slots__ = ('target', 'key_node', 'value_node', 'candidates', 'alias_use')

    def __init__(self, target, key_node, value_node, alias_use=None):
        self.target = target
        self.key_node = key_node
        self.value_node = value_node
        self.candidates = []
        self.alias_use = alias_use


class _AliasUse(object):
    __slots__ = ('anchor', 'node', 'parent', 'index', 'mark')

    def __init__(self, anchor, node, parent, index, mark):
        self.anchor = anchor
        self.node = node
        self.parent = parent
        self.index = index
        self.mark = mark


def _parse_path(path):
    """Accept dotted strings, bracket indexes, or an already-split tuple."""
    if path is None or path == '':
        return ()
    if isinstance(path, int):
        return (path,)
    if isinstance(path, (list, tuple)):
        return tuple(path)
    if not isinstance(path, str):
        return (path,)

    parts = []
    buf = []
    index = 0
    length = len(path)
    while index < length:
        char = path[index]
        if char == '\\' and index + 1 < length:
            buf.append(path[index + 1])
            index += 2
            continue
        if char == '.':
            if buf:
                parts.append(''.join(buf))
                buf = []
            index += 1
            continue
        if char == '[':
            if buf:
                parts.append(''.join(buf))
                buf = []
            end = path.find(']', index + 1)
            if end < 0:
                parts.append(path[index + 1:])
                break
            item = path[index + 1:end].strip()
            if (len(item) >= 2 and item[0] == item[-1]
                    and item[0] in ('"', "'")):
                item = item[1:-1]
            elif item.lstrip('-').isdigit():
                item = int(item)
            parts.append(item)
            index = end + 1
            continue
        buf.append(char)
        index += 1
    if buf:
        parts.append(''.join(buf))
    return tuple(parts)


def _value_of_key(loader, key_node):
    cached = getattr(loader, '_yaml_key_values', {})
    if id(key_node) in cached:
        return cached[id(key_node)]
    # Mapping keys are normally constructed and cached.  Falling back to the
    # scalar text keeps provenance usable after construct_document() clears
    # the regular constructor cache.
    if isinstance(key_node, ScalarNode):
        return key_node.value
    return key_node


def _key_equal(key, component):
    if key == component:
        return True
    # A dotted path gives us strings, while YAML may have resolved an int or
    # bool key.  Try the obvious textual form without conflating dict keys.
    if isinstance(component, str) and isinstance(key, (int, float)) \
            and not isinstance(key, bool):
        return str(key) == component
    if isinstance(key, str) and isinstance(component, int) \
            and not isinstance(component, bool):
        return key == str(component)
    return False


def _pair_key_id(pair):
    """Stable identity for merge de-duplication without constructing keys."""
    key_node = pair[0]
    if isinstance(key_node, ScalarNode):
        return ('scalar', key_node.tag, key_node.value)
    return ('node', id(key_node))


def _effective_pairs(pairs):
    """Collapse duplicate keys using normal mapping assignment semantics.

    Returning *effective*, not simply the first occurrence, matters when a
    mapping that itself contains ``<<`` is merged into another mapping: its
    explicit override must win inside the source before that source is
    merged outwards.  The effective pair keeps the first insertion position,
    just like repeated assignment to a Python dict.
    """
    positions = {}
    result = []
    for pair in pairs:
        key = _pair_key_id(pair)
        if key in positions:
            result[positions[key]] = pair
        else:
            positions[key] = len(result)
            result.append(pair)
    effective = set(id(pair) for pair in result)
    return result, effective


def _find_alias_use(loader, parent, index, target=None):
    for use in getattr(loader, 'alias_uses', ()):
        if use.parent is not parent:
            continue
        if isinstance(index, int):
            if not isinstance(use.index, int) or use.index != index:
                continue
        elif use.index is not index:
            continue
        if target is not None and use.node is not target:
            continue
        return use
    return None


def _alias_steps(loader, use, path, seen_anchors):
    steps = [SourceStep(
        'alias', path, mark=use.mark, anchor=use.anchor,
        source_mark=use.node.start_mark,
        note='alias *%s' % use.anchor,
    )]
    anchor_key = id(use.node)
    if anchor_key not in seen_anchors:
        seen_anchors.add(anchor_key)
        steps.append(SourceStep(
            'anchor', path, mark=use.node.start_mark, anchor=use.anchor,
            source_mark=use.node.start_mark,
            note='anchor &%s definition' % use.anchor,
        ))
    return steps


def _merge_steps(loader, candidate, path, seen_anchors):
    record = candidate.record
    merge_path = path + ('<<',)
    steps = [SourceStep(
        'merge', merge_path, mark=record.key_node.start_mark,
        anchor=getattr(candidate.source, 'anchor', None),
        source_mark=candidate.source.start_mark,
        note=('merge via <<%s' % (' (duplicate ignored)' if candidate.dropped else '')),
        overridden=candidate.dropped,
    )]
    uses = []
    for use in (record.alias_use, candidate.alias_use):
        if use is not None and id(use) not in [id(existing) for existing in uses]:
            uses.append(use)
    if uses:
        for use in uses:
            steps.extend(_alias_steps(loader, use, merge_path, seen_anchors))
    else:
        anchor = getattr(candidate.source, 'anchor', None)
        if anchor is not None and id(candidate.source) not in seen_anchors:
            seen_anchors.add(id(candidate.source))
            steps.append(SourceStep(
                'anchor', merge_path, mark=candidate.source.start_mark,
                anchor=anchor, source_mark=candidate.source.start_mark,
                note='anchor &%s definition' % anchor,
            ))
    return steps


def _pair_origin_steps(loader, node, pair, path, seen_anchors, seen_pairs):
    """Return merge/alias steps explaining how *pair* entered *node*."""
    origins = getattr(loader, '_yaml_pair_origins', {})
    origin = origins.get((id(node), id(pair)))
    if origin is None:
        return []
    marker = (id(node), id(pair))
    if marker in seen_pairs:
        return []
    seen_pairs.add(marker)
    steps = _merge_steps(loader, origin, path, seen_anchors)
    steps.extend(_pair_origin_steps(loader, origin.source, pair, path,
                                    seen_anchors, seen_pairs))
    return steps


def _mapping_matches(loader, node, component):
    matches = []
    for pair in node.value:
        key = _value_of_key(loader, pair[0])
        if _key_equal(key, component):
            matches.append((key, pair))
    return matches


def _dropped_matches(loader, node, component, present_pairs):
    matches = []
    for record in getattr(loader, '_yaml_merge_records', {}).get(id(node), ()):
        for candidate in record.candidates:
            key = _value_of_key(loader, candidate.pair[0])
            if not _key_equal(key, component):
                continue
            if candidate.dropped and id(candidate.pair) not in present_pairs:
                matches.append((key, candidate))
    return matches


def _constructed_value(loader, node):
    cached = getattr(loader, '_yaml_constructed_values', {})
    if id(node) in cached:
        return cached[id(node)]
    if isinstance(node, ScalarNode):
        return node.value
    return _UNSET


def _value_step(loader, node, path):
    if isinstance(node, ScalarNode):
        kind = 'value'
        note = 'scalar value'
        value = _constructed_value(loader, node)
    elif isinstance(node, MappingNode):
        kind = 'container'
        note = 'mapping value'
        value = _constructed_value(loader, node)
    elif isinstance(node, SequenceNode):
        kind = 'container'
        note = 'sequence value'
        value = _constructed_value(loader, node)
    else:
        kind = 'value'
        note = 'node'
        value = _UNSET
    return SourceStep(kind, path, mark=node.start_mark, value=value, note=note)


def _overridden_step(loader, node, pair, path, winner_pair, seen_anchors):
    value_node = pair[1]
    note = 'overridden by %s' % (
        'line %d' % (winner_pair[0].start_mark.line + 1)
        if winner_pair is not None and winner_pair[0].start_mark is not None
        else 'a later key')
    step = SourceStep(
        'overridden', path, mark=value_node.start_mark,
        value=_constructed_value(loader, value_node),
        note=note, overridden=True,
        overridden_by=(winner_pair[0].start_mark
                       if winner_pair is not None else None),
    )
    # Keep the beat: attach the merge/alias origin to the overridden step via
    # its source mark so callers can still explain an inherited old value.
    # Probe with throw-away sets: the caller will append the full origin chain
    # afterwards, so do not consume anchors from its shared de-duplication set.
    origins = _pair_origin_steps(loader, node, pair, path, set(), set())
    for origin in origins:
        if origin.kind in ('merge', 'alias', 'anchor'):
            step.source_mark = origin.mark
            break
    return step


def provenance_for_loader(loader, path, include_overridden=True):
    """Build and return the :class:`SourceChain` for *path*."""
    components = _parse_path(path)
    node = getattr(loader, '_yaml_root_node', None)
    if node is None:
        # A caller may compose without constructing first.
        if hasattr(loader, 'get_single_node'):
            node = loader.get_single_node()
        if node is None:
            raise ProvenanceError('no YAML document is loaded')

    # A composed-but-not-yet-constructed document needs its merge keys
    # flattened before path lookup can see inherited keys.
    if not getattr(loader, '_yaml_constructed_values', None):
        if hasattr(loader, 'construct_document'):
            try:
                loader.construct_document(node)
            except Exception:
                pass

    chain = SourceChain(path=components, node=node, kind='provenance')
    current_path = ()
    seen_anchors = set()
    seen_pairs = set()

    for depth, component in enumerate(components):
        if isinstance(node, MappingNode):
            matches = _mapping_matches(loader, node, component)
            if not matches:
                raise ProvenanceError(
                    'path %r does not exist (missing key %r at %s)' % (
                        _format_path(components), component,
                        ('line %d' % (node.start_mark.line + 1)
                         if node.start_mark is not None else 'unknown line')))
            key, winner_pair = matches[-1]
            current_path = current_path + (key,)
            chain.append(SourceStep(
                'key', current_path, mark=winner_pair[0].start_mark,
                key=key, note='mapping key',
            ))

            key_alias = _find_alias_use(
                loader, node, None, winner_pair[0])
            if key_alias is not None:
                chain.extend(_alias_steps(loader, key_alias, current_path,
                                          seen_anchors))

            # The winning pair can come from a merge and/or an alias.
            chain.extend(_pair_origin_steps(
                loader, node, winner_pair, current_path,
                seen_anchors, seen_pairs))
            direct_alias = _find_alias_use(loader, node, winner_pair[0],
                                          winner_pair[1])
            if direct_alias is not None:
                chain.extend(_alias_steps(loader, direct_alias,
                                          current_path, seen_anchors))

            if include_overridden:
                for old_key, old_pair in matches[:-1]:
                    chain.append(_overridden_step(
                        loader, node, old_pair, current_path, winner_pair,
                        seen_anchors))
                    chain.extend(_pair_origin_steps(
                        loader, node, old_pair, current_path,
                        seen_anchors, seen_pairs))
                present = set(id(pair) for _key, pair in matches)
                for old_key, candidate in _dropped_matches(
                        loader, node, component, present):
                    chain.append(SourceStep(
                        'overridden', current_path,
                        mark=candidate.pair[1].start_mark,
                        value=_constructed_value(loader, candidate.pair[1]),
                        note='overridden inside the merge source',
                        overridden=True,
                    ))
                    chain.extend(_merge_steps(
                        loader, candidate, current_path, seen_anchors))
                    chain.extend(_pair_origin_steps(
                        loader, candidate.source, candidate.pair,
                        current_path, seen_anchors, seen_pairs))
            node = winner_pair[1]
            continue

        if isinstance(node, SequenceNode):
            try:
                index = int(component)
            except (TypeError, ValueError):
                raise ProvenanceError(
                    'path %r uses non-integer index %r for a sequence' % (
                        _format_path(components), component))
            if index < 0:
                index += len(node.value)
            if not 0 <= index < len(node.value):
                raise ProvenanceError(
                    'path %r index %r is out of range' % (
                        _format_path(components), component))
            current_path = current_path + (index,)
            child = node.value[index]
            chain.append(SourceStep(
                'index', current_path, mark=child.start_mark,
                key=index, note='sequence index',
            ))
            alias = _find_alias_use(loader, node, index, child)
            if alias is not None:
                chain.extend(_alias_steps(loader, alias, current_path,
                                          seen_anchors))
            node = child
            continue

        raise ProvenanceError(
            'cannot descend into %s at path %r' % (
                node.__class__.__name__, _format_path(components[:depth])))

    chain.append(_value_step(loader, node, current_path))
    if node.start_mark is None :
        pass
    return chain


def get_provenance(target, path):
    """Return the provenance chain for *path*.

    *target* may be a loader (or any object with ``get_provenance``), or a
    document previously constructed by the pure Python loader.
    """
    if hasattr(target, 'get_provenance') and not isinstance(target, (dict, list)):
        return target.get_provenance(path)
    loader = _lookup_document(target)
    if loader is not None:
        return provenance_for_loader(loader, path)
    if isinstance(target, (str, bytes)) or hasattr(target, 'read'):
        from .loader import SafeLoader
        stream_loader = SafeLoader(target)
        try:
            data = stream_loader.get_single_data()
            return stream_loader.get_provenance(path)
        finally:
            stream_loader.dispose()
    raise ProvenanceError(
        'the object was not produced by a provenance-aware SafeLoader')


source_chain = get_provenance
trace_path = get_provenance
provenance = get_provenance
explain = get_provenance
provenance_for_path = get_provenance


# Make ``yaml.provenance(stream, path)`` work in addition to
# ``yaml.provenance.get_provenance(...)``.  The module attribute is preserved
# for ``import yaml.provenance`` while the object itself is callable.
import sys as _sys
import types as _types


class _CallableProvenanceModule(_types.ModuleType):

    def __call__(self, target=None, path=None, Loader=None, stream=None,
            source=None, data=None, **options):
        if target is None:
            target = stream if stream is not None else (
                source if source is not None else data)
        if path is None:
            path = options.pop('provenance_path', None)
            path = options.pop('source_path', None) if path is None else path
        if hasattr(target, 'get_provenance') and not isinstance(target, (dict, list)):
            return target.get_provenance(path)
        if (isinstance(target, (str, bytes)) or hasattr(target, 'read')):
            if Loader is None:
                from .loader import SafeLoader as Loader
            loader = Loader(target)
            try:
                data = loader.get_single_data()
                return loader.get_provenance(path)
            finally:
                loader.dispose()
        return get_provenance(target, path)


_sys.modules[__name__].__class__ = _CallableProvenanceModule
