"""Optional node-level editing for PyYAML with YAML merge (<<) attribution.

The NodeEditor works on the representation tree produced by yaml.compose
(never on constructed Python objects), so nodes carrying unknown or custom tags
keep their yaml.nodes.Node representation.

Paths are expressed against the merged view of a document (the view produced
by yaml.load after merge keys are expanded).  For every requested path the
editor traces how the value is reached through explicit pairs and merge
aliases, then plans the write as an explicit override in the original tree:

* editing a key that a worker mapping inherits from an anchored default adds a
  new explicit pair to that worker mapping -- the shared anchor is never
  touched;
* when a prefix itself is supplied through a merge, an explicit shadow chain
  is inserted at the nearest mapping owned by the addressed path;
* paths that cannot be attributed to a unique, safe write location are
  reported in EditReport.unresolved and left unchanged.

The module is opt-in: importing it or using NodeEditor does not change the
behaviour of yaml.load, yaml.dump or the existing loaders.
"""

from __future__ import annotations

__all__ = [
    'NodeEditError', 'NodeEditor', 'Attribution', 'EditReport', 'EditResult',
    'SourceRef', 'parse_path', 'format_path', 'attribute_path',
    'locate_override', 'edit_node', 'edit_yaml', 'node_edit', 'edit',
    'apply_node_edits', 'patch_yaml', 'edit_nodes', 'YamlNodeEditor',
    'YAMLEditor', 'NodeEdit', 'requests_from_edits',
]

import sys
import argparse
import types

from .error import YAMLError
from .nodes import Node, ScalarNode, SequenceNode, MappingNode
from .loader import SafeLoader
from .representer import SafeRepresenter

MERGE_TAG = 'tag:yaml.org,2002:merge'
MAPPING_TAG = 'tag:yaml.org,2002:map'

DIRECT = 'direct'
OVERRIDE = 'override'
CREATE = 'create'
CHAIN = 'chain'
AMBIGUOUS = 'ambiguous'
INVALID = 'invalid'

_UNSET = object()


def _deep_copy_node(node, memo=None):
    """Deep-copy a Node tree, preserving shared (alias) object identity.

    Marks are shared because they are immutable value objects.  The copy is
    fully detached from the source tree so editing it cannot touch anchors.
    """
    if memo is None:
        memo = {}
    if not isinstance(node, Node):
        return node
    marker = id(node)
    if marker in memo:
        return memo[marker]
    if isinstance(node, ScalarNode):
        copied = ScalarNode(node.tag, node.value, node.start_mark,
                             node.end_mark, style=node.style)
    elif isinstance(node, SequenceNode):
        copied = SequenceNode(node.tag, [], node.start_mark, node.end_mark,
                               flow_style=node.flow_style)
        memo[marker] = copied
        copied.value = [_deep_copy_node(child, memo) for child in node.value]
        return copied
    elif isinstance(node, MappingNode):
        copied = MappingNode(node.tag, [], node.start_mark, node.end_mark,
                             flow_style=node.flow_style)
        memo[marker] = copied
        copied.value = [
            (_deep_copy_node(key_node, memo), _deep_copy_node(value_node, memo))
            for key_node, value_node in node.value
        ]
        return copied
    else:
        return node
    memo[marker] = copied
    return copied


class NodeEditError(YAMLError):
    """Raised when a node edit request cannot be honoured in strict mode."""


class _AnchorRecorder(dict):
    """Dict-like loader.anchors that mirrors anchor names into sink.

    Composer.compose_document rebinds self.anchors to a fresh dict when a
    document finishes, so the recorder keeps the name -> node mapping alive
    through the external sink.
    """

    def __init__(self, sink):
        super().__init__()
        self._sink = sink

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self._sink[key] = value


class SourceRef(object):
    """A single physical node that contributes a value to a merged path."""

    def __init__(self, anchor=None, path=(), line=None, column=None, tag=None,
                 kind='key'):
        self.anchor = anchor
        self.path = tuple(path)
        self.line = line
        self.column = column
        self.tag = tag
        self.kind = kind

    def to_dict(self):
        return {
            'anchor': self.anchor,
            'path': list(self.path),
            'line': self.line,
            'column': self.column,
            'tag': self.tag,
            'kind': self.kind,
        }

    def __repr__(self):
        location = '%s:%s' % (self.line, self.column) if self.line else '?'
        anchor = "anchor '%s' " % self.anchor if self.anchor else ''
        return 'SourceRef(%s%s, path=%r)' % (
            anchor, location, format_path(self.path))


def _coerce_segment(segment):
    if isinstance(segment, bool):
        return segment
    if isinstance(segment, int):
        return segment
    if isinstance(segment, str):
        return segment
    raise NodeEditError(
        'path segments must be strings or integers, got %r'
        % type(segment).__name__)


def _maybe_number(token):
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    if token.lstrip('+-').isdigit():
        try:
            return int(token)
        except ValueError:
            pass
    return token


def parse_path(path):
    """Parse a path into a tuple of string/int segments.

    Accepts dotted paths such as workers.worker1.timeout, bracketed indices
    such as workers[0].timeout and explicit segment sequences such as
    ['workers', 'worker1', 'timeout'].  Numeric segments become integers so
    they address sequence items.
    """
    if isinstance(path, Node):
        raise NodeEditError('a node is not a path')
    if isinstance(path, (list, tuple)):
        return tuple(_coerce_segment(part) for part in path)
    if not isinstance(path, str):
        raise NodeEditError(
            'path must be a string or a sequence of segments, got %r'
            % type(path).__name__)
    text = path.strip()
    if not text:
        raise NodeEditError('path must not be empty')
    segments = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == '.':
            index += 1
            continue
        if char == '[':
            end = text.find(']', index + 1)
            if end == -1:
                raise NodeEditError('unterminated bracket in path %r' % path)
            inner = text[index + 1:end].strip()
            if inner.lstrip('+-').isdigit():
                segments.append(int(inner))
            else:
                segments.append(_maybe_number(inner))
            index = end + 1
            continue
        end = index
        while end < length and text[end] not in '.[':
            end += 1
        segments.append(_maybe_number(text[index:end]))
        index = end
    if not segments:
        raise NodeEditError('path %r contains no segments' % path)
    return tuple(segments)


def format_path(path):
    """Render a normalized path tuple as a dotted/bracketed string."""
    rendered = ''
    for segment in path:
        if isinstance(segment, int) and not isinstance(segment, bool):
            part = '[%d]' % segment
            rendered += part
        else:
            text = str(segment)
            if '.' in text or '[' in text or ']' in text:
                rendered += '[%s]' % text
            else:
                rendered += ('.' if rendered else '') + text
    return rendered


class Attribution(object):
    """Attribution of one requested path to physical node locations.

    status is one of the module status constants.  applied tells whether
    NodeEditor.set mutated the tree.  The write fields identify the exact
    mapping/sequence and pair/index the edit uses.
    """

    def __init__(self, path, status, *, applied=False, action=None,
                 reasons=None, write_container=None, write_key=None,
                 pair_index=None, item_index=None, insert_index=None,
                 key_node=None, value_node=None, current_node=None,
                 candidates=None, provenance=None, anchor=None,
                 shared=False, ambiguous_provenance=False, request_value=_UNSET):
        self.path = tuple(path)
        self.status = status
        self.applied = applied
        self.action = action
        self.reasons = list(reasons or [])
        self.write_container = write_container
        self.write_key = write_key
        self.pair_index = pair_index
        self.item_index = item_index
        self.insert_index = insert_index
        self.key_node = key_node
        self.value_node = value_node
        self.current_node = current_node
        self.candidates = list(candidates or [])
        self.provenance = list(provenance or [])
        self.anchor = anchor
        self.shared = shared
        self.ambiguous_provenance = ambiguous_provenance
        self.request_value = (None if request_value is _UNSET
                              else request_value)

    @property
    def path_text(self):
        return format_path(self.path)

    @property
    def unresolved(self):
        return self.status in (AMBIGUOUS, INVALID)

    def to_dict(self):
        container = self.write_container
        location = None
        if isinstance(container, Node) and container.start_mark is not None:
            location = {'line': container.start_mark.line + 1,
                        'column': container.start_mark.column + 1}
        return {
            'path': self.path_text,
            'segments': list(self.path),
            'status': self.status,
            'applied': self.applied,
            'action': self.action,
            'reasons': list(self.reasons),
            'write_location': location,
            'write_key': (self.write_key.value
                          if isinstance(self.write_key, ScalarNode) else None),
            'pair_index': self.pair_index,
            'item_index': self.item_index,
            'insert_index': self.insert_index,
            'anchor': self.anchor,
            'shared': self.shared,
            'ambiguous_provenance': self.ambiguous_provenance,
            'current_tag': (self.current_node.tag
                            if isinstance(self.current_node, Node) else None),
            'candidates': [ref.to_dict() for ref in self.candidates],
            'provenance': [ref.to_dict() for ref in self.provenance],
        }

    def __repr__(self):
        return 'Attribution(%r, status=%s, applied=%s)' % (
            self.path_text, self.status, self.applied)


class EditReport(object):
    """Collects Attribution results for one or more edit requests."""

    def __init__(self, attributions=None):
        self.attributions = list(attributions or [])

    def add(self, attribution):
        self.attributions.append(attribution)
        return attribution

    @property
    def applied(self):
        return [item for item in self.attributions if item.applied]

    @property
    def unresolved(self):
        """Canonical path texts that could not be clearly attributed."""
        return [item.path_text for item in self.attributions
                if item.unresolved]

    @property
    def ambiguous(self):
        return [item.path_text for item in self.attributions
                if item.status == AMBIGUOUS]

    @property
    def invalid(self):
        return [item.path_text for item in self.attributions
                if item.status == INVALID]

    @property
    def warnings(self):
        result = []
        for item in self.attributions:
            for reason in item.reasons:
                result.append('%s: %s' % (item.path_text, reason))
            if item.shared and item.applied:
                who = ("'%s'" % item.anchor) if item.anchor else 'an anchor'
                result.append(
                    '%s: edit targets anchor-shared node %s; all aliases '
                    'observe the change' % (item.path_text, who))
            if item.ambiguous_provenance:
                result.append(
                    '%s: key is defined by more than one merge source; '
                    'precedence picks the first' % item.path_text)
        return result

    @property
    def changed(self):
        return bool(self.applied)

    @property
    def resolved(self):
        """Canonical path texts that were successfully applied."""
        return [item.path_text for item in self.applied]

    @property
    def failed(self):
        """Alias for the unresolved path list."""
        return self.unresolved

    def __bool__(self):
        return not self.unresolved

    def __contains__(self, path_text):
        target = (format_path(parse_path(path_text))
                  if isinstance(path_text, str)
                  else format_path(path_text))
        return any(item.path_text == target for item in self.attributions)

    def get(self, path):
        target = parse_path(path) if isinstance(path, str) else tuple(path)
        for item in self.attributions:
            if item.path == target:
                return item
        return None

    def to_dict(self):
        return {
            'changed': self.changed,
            'applied': [item.path_text for item in self.applied],
            'unresolved': self.unresolved,
            'ambiguous': self.ambiguous,
            'invalid': self.invalid,
            'warnings': self.warnings,
            'attributions': [item.to_dict() for item in self.attributions],
        }

    def __repr__(self):
        return 'EditReport(applied=%d, unresolved=%r)' % (
            len(self.applied), self.unresolved)


class EditResult(str):
    """Emitted YAML text (a str) carrying the EditReport.

    Being a str subclass the result can be passed directly to
    yaml.safe_load or written to a file; report exposes the attribution
    report and root the edited node tree.
    """

    def __new__(cls, text, report=None, root=None, editor=None):
        obj = str.__new__(cls, text)
        obj.report = report
        obj.root = root
        obj.editor = editor
        return obj

    @property
    def text(self):
        return str(self)

    def as_tuple(self):
        return str(self), self.report

    def __repr__(self):
        return 'EditResult(%r, report=%r)' % (str(self), self.report)


class _Edge(object):
    __slots__ = ('kind', 'container', 'index', 'key_node', 'child', 'segment')

    def __init__(self, kind, container, index, key_node, child, segment):
        self.kind = kind
        self.container = container
        self.index = index
        self.key_node = key_node
        self.child = child
        self.segment = segment


class _Plan(object):
    def __init__(self, path):
        self.path = path
        self.status = None
        self.action = None
        self.reasons = []
        self.edges = []
        self.boundary = None
        self.remaining = None
        self.last_edge = None
        self.write_container = None
        self.write_key = None
        self.pair_index = None
        self.insert_index = None


def requests_from_edits(edits):
    """Normalize a mapping / pair iterable into (path_tuple, value) list."""
    if isinstance(edits, dict):
        requests = []
        for key, value in edits.items():
            path = parse_path(key) if isinstance(key, str) else tuple(key)
            requests.append((path, value))
        return requests
    if isinstance(edits, tuple) and len(edits) == 2 and (
            isinstance(edits[0], str)
            or (isinstance(edits[0], (list, tuple))
                and all(isinstance(part, (str, int)) for part in edits[0]))):
        path = edits[0]
        path = parse_path(path) if isinstance(path, str) else tuple(path)
        return [(path, edits[1])]
    if isinstance(edits, (list, tuple)):
        requests = []
        for item in edits:
            if hasattr(item, 'path') and hasattr(item, 'value'):
                path = item.path
                path = parse_path(path) if isinstance(path, str) else tuple(path)
                requests.append((path, item.value))
            elif isinstance(item, tuple) and len(item) == 2:
                path, value = item
                path = parse_path(path) if isinstance(path, str) else tuple(path)
                requests.append((path, value))
            else:
                raise NodeEditError(
                    'each edit must be a (path, value) pair, got %r' % (item,))
        return requests
    raise NodeEditError(
        'edits must be a mapping or an iterable of (path, value) pairs, '
        'got %r' % type(edits).__name__)


class NodeEditor(object):
    """Merge-aware node-level editor for a single YAML document.

    Parameters
    ----------
    source:
        YAML text, bytes, a file-like object, or an existing Node tree.
    root:
        Explicit node tree to edit; when given, source is ignored.
    Loader:
        Loader class used to compose the node tree.  Composition never runs
        constructors, so unknown tags are preserved.
    Dumper:
        Dumper class used by dump (defaults to the PyYAML Dumper).
    """

    def __init__(self, source=None, *, root=None, Loader=SafeLoader,
                 Dumper=None):
        self.Loader = Loader
        self.Dumper = Dumper
        self._loader = None
        self._anchor_index = {}
        if root is not None:
            self.root = root
        elif isinstance(source, Node):
            self.root = source
        elif source is None:
            raise NodeEditError('NodeEditor requires a YAML source or root node')
        else:
            loader = Loader(source)
            recorder = _AnchorRecorder(self._anchor_index)
            loader.anchors = recorder
            node_root = loader.get_single_node()
            if node_root is None:
                raise NodeEditError('cannot edit an empty YAML document')
            self.root = node_root
            self._loader = loader
        self._anchor_of = {}
        for anchor_name, anchor_node in self._anchor_index.items():
            self._anchor_of.setdefault(anchor_node, anchor_name)
        self._occurrence = {}
        self._shared = set()
        self._shared_subtree = set()
        self._rebuild_sharing_index()
        self.attributions = []

    # -- tree index -------------------------------------------------------

    def _rebuild_sharing_index(self):
        counts = {}
        visited = set()
        stack = [self.root]
        while stack:
            node = stack.pop()
            if id(node) in visited:
                continue
            visited.add(id(node))
            children = []
            if isinstance(node, MappingNode):
                for key_node, value_node in node.value:
                    children.append(key_node)
                    children.append(value_node)
            elif isinstance(node, SequenceNode):
                children.extend(node.value)
            for child in children:
                counts[child] = counts.get(child, 0) + 1
                if id(child) not in visited:
                    stack.append(child)
        self._occurrence = counts
        self._shared = {node for node, count in counts.items() if count >= 2}
        shared_subtree = set()
        for shared_node in self._shared:
            stack = [shared_node]
            while stack:
                node = stack.pop()
                if node in shared_subtree:
                    continue
                shared_subtree.add(node)
                if isinstance(node, MappingNode):
                    for key_node, value_node in node.value:
                        stack.append(key_node)
                        stack.append(value_node)
                elif isinstance(node, SequenceNode):
                    stack.extend(node.value)
        self._shared_subtree = shared_subtree

    # -- key / merge helpers ----------------------------------------------

    def _construct_key(self, key_node):
        if self._loader is not None:
            try:
                return self._loader.construct_object(key_node)
            except Exception:
                return key_node.value
        return key_node.value

    def _key_equals(self, key_node, segment):
        if not isinstance(key_node, ScalarNode):
            return False
        if key_node.value == segment:
            return True
        constructed = self._construct_key(key_node)
        if constructed == segment:
            return True
        if isinstance(segment, (str, int)) and not isinstance(segment, bool):
            try:
                if str(constructed) == str(segment):
                    return True
            except Exception:
                pass
        return False

    def _merge_source_pairs(self, mapping):
        """Yield (merge_key_node, source_mapping_node) in precedence order."""
        for key_node, value_node in mapping.value:
            if key_node.tag != MERGE_TAG:
                continue
            if isinstance(value_node, MappingNode):
                yield key_node, value_node
            elif isinstance(value_node, SequenceNode):
                for subnode in value_node.value:
                    if isinstance(subnode, MappingNode):
                        yield key_node, subnode

    def _ref_for(self, key_node, value_node, kind='key'):
        anchor = self._anchor_of.get(value_node)
        if anchor is None and isinstance(key_node, Node):
            anchor = self._anchor_of.get(key_node)
        mark = getattr(key_node, 'start_mark', None)
        if mark is None:
            mark = getattr(value_node, 'start_mark', None)
        line = (mark.line + 1) if mark is not None else None
        column = (mark.column + 1) if mark is not None else None
        tag = value_node.tag if isinstance(value_node, Node) else None
        return SourceRef(anchor=anchor, line=line, column=column, tag=tag,
                         kind=kind)

    def _lookup_effective(self, mapping, segment, hops=None, seen=None):
        """Resolve one key in the merged view with merge precedence.

        Explicit local pairs win (the last duplicate wins, matching load
        behaviour); otherwise merge sources are tried in document order and
        the first source defining the key wins.
        """
        if hops is None:
            hops = []
        if seen is None:
            seen = set()
        explicit = [(index, key_node, value_node)
                    for index, (key_node, value_node) in enumerate(mapping.value)
                    if key_node.tag != MERGE_TAG
                    and self._key_equals(key_node, segment)]
        if explicit:
            _index, key_node, value_node = explicit[-1]
            return value_node, mapping, key_node, hops + [
                self._ref_for(key_node, value_node, kind='key')]
        for merge_key, source in self._merge_source_pairs(mapping):
            if id(source) in seen:
                continue
            merge_hop = hops + [self._ref_for(merge_key, source, kind='merge')]
            result = self._lookup_effective(
                source, segment, merge_hop, seen | {id(source)})
            if result is not None:
                return result
        return None

    def _collect_definitions(self, mapping, segment, out, seen_nodes):
        for key_node, value_node in mapping.value:
            if key_node.tag == MERGE_TAG:
                for _merge_key, source in self._merge_source_pairs(mapping):
                    if id(source) in seen_nodes:
                        continue
                    self._collect_definitions(
                        source, segment, out, seen_nodes | {id(source)})
            elif self._key_equals(key_node, segment):
                if id(value_node) not in seen_nodes:
                    seen_nodes.add(id(value_node))
                    out.append(self._ref_for(key_node, value_node, kind='key'))

    def _resolve_path(self, node, path):
        """Walk a path in the merged view; return (leaf, provenance, terminal)."""
        current = node
        provenance = []
        terminal_mapping = None
        for segment in path:
            if isinstance(current, MappingNode):
                result = self._lookup_effective(current, segment)
                if result is None:
                    return None, provenance, None
                value_node, defining_mapping, _key, hops = result
                provenance = hops
                current = value_node
                terminal_mapping = defining_mapping
            elif (isinstance(current, SequenceNode)
                  and isinstance(segment, int) and not isinstance(segment, bool)):
                if not 0 <= segment < len(current.value):
                    return None, provenance, None
                current = current.value[segment]
            else:
                return None, provenance, None
        return current, provenance, terminal_mapping

    def _merged_info(self, path):
        leaf, provenance, terminal_mapping = self._resolve_path(self.root, path)
        candidates = []
        if terminal_mapping is not None and path:
            self._collect_definitions(
                terminal_mapping, path[-1], candidates, set())
        return leaf, provenance, candidates

    # -- planning ---------------------------------------------------------

    def _plan(self, path):
        plan = _Plan(path)
        current = self.root
        for segment in path:
            if isinstance(current, MappingNode):
                matches = [(pair_index, key_node, value_node)
                           for pair_index, (key_node, value_node)
                           in enumerate(current.value)
                           if key_node.tag != MERGE_TAG
                           and self._key_equals(key_node, segment)]
                if len(matches) > 1:
                    plan.status = AMBIGUOUS
                    line = current.start_mark.line + 1 if current.start_mark else 1
                    plan.reasons.append(
                        'duplicate key %r in mapping at line %d; cannot '
                        'pick the write pair' % (segment, line))
                    return plan
                if matches:
                    pair_index, key_node, child = matches[0]
                    plan.edges.append(_Edge(
                        'pair', current, pair_index, key_node, child, segment))
                    current = child
                    continue
                plan.boundary = current
                break
            if isinstance(current, SequenceNode):
                if (isinstance(segment, int) and not isinstance(segment, bool)
                        and 0 <= segment < len(current.value)):
                    container = current
                    child = current.value[segment]
                    plan.edges.append(_Edge(
                        'item', container, segment, None, child, segment))
                    current = child
                    continue
                plan.status = INVALID
                line = current.start_mark.line + 1 if current.start_mark else 1
                plan.reasons.append(
                    'sequence index %r out of range at line %d'
                    % (segment, line))
                return plan
            plan.status = INVALID
            plan.reasons.append(
                'cannot descend into %s with segment %r on path %s'
                % (getattr(current, 'id', type(current).__name__), segment,
                   format_path(path)))
            return plan
        if plan.boundary is not None:
            # Recompute the remaining suffix from the first unconsumed index.
            consumed = len(plan.edges)
            plan.remaining = tuple(path[consumed:])
            _leaf, _prov, _term = self._resolve_path(plan.boundary, plan.remaining)
            if plan.boundary in self._shared_subtree:
                plan.status = AMBIGUOUS
                line = plan.boundary.start_mark.line + 1 if plan.boundary.start_mark else 1
                plan.reasons.append(
                    'write location at line %d is inside an anchor-shared '
                    'subtree; editing it would change every alias' % line)
                return plan
            plan.status = OVERRIDE if _leaf is not None else CREATE
            plan.action = ('insert-explicit'
                           if len(plan.remaining) == 1
                           else 'create-shadow-chain')
            return plan
        plan.status = DIRECT
        plan.action = 'replace'
        plan.last_edge = plan.edges[-1] if plan.edges else None
        return plan

    def _anchor_from_refs(self, provenance, candidates, current_node):
        for ref in reversed(provenance):
            if ref.anchor:
                return ref.anchor
        for ref in candidates:
            if ref.anchor:
                return ref.anchor
        if isinstance(current_node, Node):
            return self._anchor_of.get(current_node)
        return None

    def _attribution(self, path, plan, merged, *, applied, value_node=None,
                     request_value=_UNSET):
        current_node, provenance, candidates = merged
        ambiguous_provenance = len(candidates) > 1
        shared = False
        anchor = self._anchor_from_refs(provenance, candidates, current_node)
        write_container = None
        write_key = None
        pair_index = None
        item_index = None
        insert_index = None
        key_node = None
        if plan.status == DIRECT and plan.last_edge is not None:
            edge = plan.last_edge
            write_container = edge.container
            if edge.kind == 'pair':
                write_key = edge.key_node
                pair_index = edge.index
                key_node = edge.key_node
            else:
                item_index = edge.index
            shared = edge.container in self._shared_subtree
            if anchor is None:
                anchor = self._anchor_of.get(edge.container)
        elif plan.status in (OVERRIDE, CREATE, CHAIN):
            write_container = plan.write_container or plan.boundary
            write_key = plan.write_key or self._as_key_node(path[-1])
            insert_index = plan.insert_index
            key_node = plan.write_key
            if key_node is None:
                key_node = write_key
            shared = plan.boundary in self._shared_subtree
        elif plan.status == AMBIGUOUS:
            write_container = plan.boundary
        return Attribution(
            path, plan.status, applied=applied, action=plan.action,
            reasons=plan.reasons, write_container=write_container,
            write_key=write_key, pair_index=pair_index, item_index=item_index,
            insert_index=insert_index, key_node=key_node,
            value_node=value_node, current_node=current_node,
            candidates=candidates, provenance=provenance, anchor=anchor,
            shared=shared, ambiguous_provenance=ambiguous_provenance,
            request_value=request_value)

    # -- mutation ----------------------------------------------------------

    def _as_key_node(self, segment):
        if isinstance(segment, ScalarNode):
            return segment
        return SafeRepresenter(sort_keys=False).represent_data(segment)

    def _as_value_node(self, value):
        if isinstance(value, Node):
            return value
        return SafeRepresenter(sort_keys=False).represent_data(value)

    def _apply_plan(self, plan, value_node):
        if plan.status == DIRECT:
            edge = plan.last_edge
            if edge.kind == 'pair':
                container = edge.container
                index = edge.index
                key_node = container.value[index][0]
                container.value[index] = (key_node, value_node)
                plan.write_container = container
                plan.write_key = key_node
                plan.pair_index = index
            else:
                container = edge.container
                index = edge.index
                container.value[index] = value_node
                plan.write_container = container
                plan.item_index = index
            return
        container = plan.boundary
        remaining = tuple(plan.remaining)
        leaf_key = self._as_key_node(remaining[-1])
        if len(remaining) == 1:
            # The leaf itself is the first missing segment: add the explicit
            # override pair to the consumer mapping.  Its own << merge (if
            # any) keeps supplying sibling keys.
            container.value.append((leaf_key, value_node))
            plan.write_container = container
            plan.write_key = leaf_key
            plan.insert_index = len(container.value) - 1
            return
        # A prefix is merge-supplied: materialize an explicit shadow subtree
        # seeded from a detached deep copy of the current merged prefix so
        # sibling keys survive the override, then apply the deeper path inside
        # the copy with the same attribution rules.
        first_segment = remaining[0]
        first_key = self._as_key_node(first_segment)
        seed, _prov, _term = self._resolve_path(container, (first_segment,))
        if isinstance(seed, Node):
            shadow_root = _deep_copy_node(seed)
            shadow_editor = NodeEditor(root=shadow_root, Loader=self.Loader,
                                        Dumper=self.Dumper)
            sub_attribution = shadow_editor.set(remaining[1:], value_node)
            if sub_attribution.unresolved:
                raise NodeEditError(
                    'cannot materialize shadow for %s: %s'
                    % (format_path(plan.path),
                       '; '.join(sub_attribution.reasons)))
        else:
            shadow_root = MappingNode(
                MAPPING_TAG, [], start_mark=None, end_mark=None,
                flow_style=None)
            shadow_editor = NodeEditor(root=shadow_root, Loader=self.Loader,
                                        Dumper=self.Dumper)
            sub_attribution = shadow_editor.set(remaining[1:], value_node)
            if sub_attribution.unresolved:
                raise NodeEditError(
                    'cannot create shadow chain for %s: %s'
                    % (format_path(plan.path),
                       '; '.join(sub_attribution.reasons)))
        container.value.append((first_key, shadow_root))
        plan.write_container = container
        plan.write_key = first_key
        plan.insert_index = len(container.value) - 1

    def attribute(self, path):
        """Return an Attribution for path without mutating the tree."""
        segments = parse_path(path) if isinstance(path, str) else tuple(path)
        merged = self._merged_info(segments)
        plan = self._plan(segments)
        return self._attribution(segments, plan, merged, applied=False)

    locate = attribute
    plan_path = attribute

    def set(self, path, value=_UNSET, *, strict=False):
        """Set path to value using the attributed write location.

        Returns the Attribution.  Paths that cannot be clearly attributed are
        reported and left untouched; pass strict=True to raise NodeEditError.
        """
        if value is _UNSET:
            raise NodeEditError('set() requires a value')
        segments = parse_path(path) if isinstance(path, str) else tuple(path)
        merged = self._merged_info(segments)
        plan = self._plan(segments)
        if plan.status in (AMBIGUOUS, INVALID):
            attribution = self._attribution(
                segments, plan, merged, applied=False, request_value=value)
            self.attributions.append(attribution)
            if strict:
                raise NodeEditError(
                    'cannot edit %s: %s'
                    % (attribution.path_text, '; '.join(attribution.reasons)))
            return attribution
        value_node = self._as_value_node(value)
        try:
            self._apply_plan(plan, value_node)
        except NodeEditError as exc:
            plan.status = AMBIGUOUS
            plan.action = None
            plan.reasons.append(str(exc))
            attribution = self._attribution(
                segments, plan, merged, applied=False, request_value=value)
            self.attributions.append(attribution)
            if strict:
                raise
            return attribution
        self._rebuild_sharing_index()
        attribution = self._attribution(
            segments, plan, merged, applied=True, value_node=value_node,
            request_value=value)
        self.attributions.append(attribution)
        return attribution

    def edit(self, edits, *, strict=False):
        """Apply a mapping or iterable of (path, value) edits.

        Returns an EditReport for this batch.  Cumulative attributions are
        available as self.attributions and the report property.
        """
        requests = requests_from_edits(edits)
        report = EditReport()
        for path, value in requests:
            report.add(self.set(path, value, strict=strict))
        if strict and report.unresolved:
            raise NodeEditError(
                'unattributable path(s): %s' % ', '.join(report.unresolved))
        return report

    def apply(self, edits, *, strict=False):
        return self.edit(edits, strict=strict)

    @property
    def report(self):
        return EditReport(self.attributions)

    # -- output ------------------------------------------------------------

    def dump(self, stream=None, Dumper=None, **kwargs):
        """Serialize the edited node tree.

        With stream=None (default) the YAML text is returned; otherwise it is
        written to the stream and None is returned.  Keyword arguments are
        forwarded to yaml.serialize (for example indent=2).
        """
        from . import serialize as _serialize
        dumper_cls = Dumper if Dumper is not None else self.Dumper
        if dumper_cls is None:
            from .dumper import Dumper as _DefaultDumper
            dumper_cls = _DefaultDumper
        return _serialize(self.root, stream=stream, Dumper=dumper_cls,
                          **kwargs)

    def to_yaml(self, **kwargs):
        return self.dump(**kwargs)

    def save(self, filename, encoding='utf-8', **kwargs):
        with open(filename, 'w', encoding=encoding) as stream:
            self.dump(stream=stream, **kwargs)

    def __str__(self):
        return self.dump()


def attribute_path(source, path, *, Loader=SafeLoader):
    """Compose source and attribute path without editing."""
    return NodeEditor(source, Loader=Loader).attribute(path)


locate_override = attribute_path
locate = attribute_path
resolve_attribution = attribute_path


def edit_node(source, edits=None, value=_UNSET, *, Loader=SafeLoader,
              Dumper=None, strict=False, **dump_kwargs):
    """Node-level merge-aware edit entry point.

    Call forms::

        edit_node(yaml_text, {'workers.worker1.timeout': 60})
        edit_node(yaml_text, 'workers.worker1.timeout', 60)
        edit_node(root_node, [('a.b', 1), ('c', 2)])

    Returns an EditResult (a str subclass holding the emitted YAML, with
    .report and .root).  When source is an existing node tree it is mutated
    in place as well.
    """
    editor = NodeEditor(source, Loader=Loader, Dumper=Dumper)
    if value is not _UNSET:
        if isinstance(edits, str):
            requests = [(parse_path(edits), value)]
        elif isinstance(edits, (list, tuple)):
            requests = [(tuple(edits), value)]
        else:
            raise NodeEditError('path must be a string or segment sequence')
        report = editor.edit(requests, strict=strict)
    else:
        report = editor.edit(edits, strict=strict)
    text = editor.dump(**dump_kwargs)
    return EditResult(text, report=report, root=editor.root, editor=editor)


edit_yaml = edit_node
node_edit = edit_node
edit = edit_node
apply_node_edits = edit_node
patch_yaml = edit_node
edit_nodes = edit_node
YamlNodeEditor = NodeEditor
YAMLEditor = NodeEditor
NodeEdit = NodeEditor
YAMLNodeEditor = NodeEditor
NodeEditReport = EditReport
NodeEditResult = EditResult
PathAttribution = Attribution
edit_yaml_node = edit_node
node_level_edit = edit_node


class _CallableNodeEditModule(types.ModuleType):
    """Module object that is also callable as the main edit entry point.

    This lets callers use both the module attribute access
    (yaml.node_edit.NodeEditor) and the functional call
    (yaml.node_edit(source, edits)) through the same name.
    """

    def __call__(self, source, edits=None, value=_UNSET, **kwargs):
        return edit_node(source, edits, value, **kwargs)


sys.modules[__name__].__class__ = _CallableNodeEditModule


def main(argv=None):
    """Command line front-end: python -m yaml.node_edit FILE --set p=v."""
    parser = argparse.ArgumentParser(
        prog='python -m yaml.node_edit',
        description='Merge-aware node-level YAML editing.')
    parser.add_argument('file', nargs='?', help='YAML file (default: stdin)')
    parser.add_argument('--set', dest='sets', action='append', default=[],
                        metavar='PATH=VALUE',
                        help='set PATH to VALUE (VALUE is parsed as YAML)')
    parser.add_argument('--out', '-o', default=None, help='output file')
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, 'r', encoding='utf-8') as stream:
            source = stream.read()
    else:
        source = sys.stdin.read()

    edits = {}
    from . import safe_load as _safe_load
    for item in args.sets:
        if '=' not in item:
            parser.error('--set expects PATH=VALUE, got %r' % item)
        path_text, raw_value = item.split('=', 1)
        try:
            parsed_value = _safe_load(raw_value)
        except Exception:
            parsed_value = raw_value
        edits[path_text.strip()] = parsed_value

    result = edit_node(source, edits)
    output = str(result)
    if args.out:
        with open(args.out, 'w', encoding='utf-8') as stream:
            stream.write(output)
    else:
        sys.stdout.write(output)
    if result.report.unresolved:
        for path_text in result.report.unresolved:
            print('warning: unattributed path: %s' % path_text,
                  file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
