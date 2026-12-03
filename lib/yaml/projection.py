"""Structural projection (trimming) for YAML documents.

A unified build configuration typically describes many jobs in one YAML
document. A release only needs a handful of deployment jobs, but those jobs
may reference mappings that were defined in sections which should otherwise
be cut away (through YAML anchors/aliases and the merge key '<<').

This module provides a structural projection interface:

* project_yaml / project_file select one or more business paths (for example
  jobs.deploy-prod) from a parsed document;
* the selected subtrees are kept together with every node they reach through
  the parsed node graph, so anchor definitions that lived in pruned sections
  are still carried into the result;
* the projected graph is serialized back to YAML text and is independently
  re-read with the stock yaml.SafeLoader, guaranteeing the output is a
  reloadable, self-contained document;
* the caller chooses the object identity strategy for the returned target
  jobs (objects from the source parse or objects produced by re-reading the
  result file).

Semantics in detail
-------------------

Business paths
    A path is a dotted sequence of mapping keys, e.g. jobs.deploy-prod.
    Keys containing dots, spaces or quotes can be addressed with bracket
    notation: jobs['deploy.prod']. Numeric segments resolve against sequences
    (items[0]). A path may also be passed as a tuple/list of raw segments.
    Paths are resolved against the composed node tree, not the constructed
    Python data, so the YAML structure (including order and duplicates) stays
    visible. When a mapping contains duplicate keys the lookup follows the
    last occurrence, matching what SafeLoader constructs.

Same-name (duplicate) keys
    The duplicate_keys policy controls pairs inside the projected graph:

    * 'keep' (default): every pair is preserved in document order. The
      emitted file is read by the original SafeLoader exactly like the
      source, i.e. standard last-key-wins construction applies;
    * 'last_wins' / 'first_wins': each retained mapping is collapsed to one
      pair per key. last_wins keeps the value of the final occurrence at the
      position of the first (matching SafeLoader mapping order semantics);
      first_wins keeps the first pair;
    * 'error': projection raises ProjectionError if any retained mapping
      still contains a repeated key.

Alias graph
    After composition, an alias event is the same yaml.nodes.Node object as
    its anchor definition. The projection therefore closes over the node
    graph by reachability: shared definitions referenced by selected jobs are
    retained automatically even when their defining top-level section is
    pruned. With aliases='graph' (default) shared nodes are serialized with
    anchors and aliases, preserving graph sharing (and the original anchor
    names when they are still needed). With aliases='inline' every reference
    site receives its own expanded copy of the referenced subtree, so the
    output contains no anchors/aliases for acyclic sharing; genuine cycles
    remain cyclic.

Cycles
    YAML allows recursive graphs through anchors (a: &a {next: *a}). Cycles
    inside the retained closure are preserved: the serializer emits an anchor
    at the cycle head and an alias at the back edge, and the stock SafeLoader
    reconstructs a cyclic Python object graph. Projection never unfolds or
    rejects cycles.

Reload and identity
    Every result carries text (the projected YAML), reloaded_document (the
    independent SafeLoader read of that text) and source_document (the
    SafeLoader read of the original input). ProjectionResult.targets returns
    the selected jobs according to the identity strategy: 'reloaded'
    (default) hands out the objects from the independent result-file read
    (equal values, fresh identities), while 'source' hands out the exact
    objects constructed from the source document (identity preserved).
    source_targets and reloaded_targets are always available.

Command line
    python -m yaml.projection build.yaml -o deploy.yaml -s jobs.deploy-prod
"""

from __future__ import annotations

import argparse
import io
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .emitter import Emitter
from .error import YAMLError
from .loader import SafeLoader
from .nodes import MappingNode, Node, ScalarNode, SequenceNode
from .resolver import Resolver
from .serializer import Serializer

__all__ = [
    "ProjectionError",
    "PathResolutionError",
    "IDENTITY_SOURCE",
    "IDENTITY_RELOADED",
    "DUPLICATE_KEEP",
    "DUPLICATE_LAST_WINS",
    "DUPLICATE_FIRST_WINS",
    "DUPLICATE_ERROR",
    "ALIAS_GRAPH",
    "ALIAS_INLINE",
    "PathSelection",
    "ProjectionResult",
    "parse_business_path",
    "resolve_path",
    "navigate_data",
    "project_yaml",
    "project_file",
    "render_projection",
    "main",
    "project",
]
IDENTITY_SOURCE = "source"
IDENTITY_RELOADED = "reloaded"

_IDENTITY_ALIASES = {
    "source": IDENTITY_SOURCE,
    "preserve": IDENTITY_SOURCE,
    "original": IDENTITY_SOURCE,
    "identity": IDENTITY_SOURCE,
    "same": IDENTITY_SOURCE,
    "reloaded": IDENTITY_RELOADED,
    "reload": IDENTITY_RELOADED,
    "file": IDENTITY_RELOADED,
    "fresh": IDENTITY_RELOADED,
    "projected": IDENTITY_RELOADED,
    "value": IDENTITY_RELOADED,
    "copy": IDENTITY_RELOADED,
}

DUPLICATE_KEEP = "keep"
DUPLICATE_LAST_WINS = "last_wins"
DUPLICATE_FIRST_WINS = "first_wins"
DUPLICATE_ERROR = "error"

_DUPLICATE_ALIASES = {
    "keep": DUPLICATE_KEEP,
    "preserve": DUPLICATE_KEEP,
    "all": DUPLICATE_KEEP,
    "last_wins": DUPLICATE_LAST_WINS,
    "last-wins": DUPLICATE_LAST_WINS,
    "last": DUPLICATE_LAST_WINS,
    "lastwin": DUPLICATE_LAST_WINS,
    "first_wins": DUPLICATE_FIRST_WINS,
    "first-wins": DUPLICATE_FIRST_WINS,
    "first": DUPLICATE_FIRST_WINS,
    "firstwin": DUPLICATE_FIRST_WINS,
    "error": DUPLICATE_ERROR,
    "strict": DUPLICATE_ERROR,
    "raise": DUPLICATE_ERROR,
}

ALIAS_GRAPH = "graph"
ALIAS_INLINE = "inline"

_ALIAS_ALIASES = {
    "graph": ALIAS_GRAPH,
    "preserve": ALIAS_GRAPH,
    "shared": ALIAS_GRAPH,
    "sharing": ALIAS_GRAPH,
    "anchors": ALIAS_GRAPH,
    "inline": ALIAS_INLINE,
    "resolve": ALIAS_INLINE,
    "expand": ALIAS_INLINE,
    "copy": ALIAS_INLINE,
    "flatten": ALIAS_INLINE,
}


class ProjectionError(YAMLError):
    """Raised when a YAML document cannot be projected with the policy."""


class PathResolutionError(ProjectionError):
    """A business path does not resolve inside the parsed document."""


@dataclass
class PathSelection:
    """One resolved business-path selection."""

    selector: Any
    segments: Tuple[Any, ...]
    display: str
    node: Node
    output_segments: Tuple[Any, ...] = ()


@dataclass
class ProjectionResult:
    """Outcome of a projection; targets honor the identity strategy."""

    text: str
    node: Node
    selections: Tuple[PathSelection, ...]
    source_document: Any
    reloaded_document: Any
    identity: str
    duplicate_keys: str
    aliases: str
    anchor_names: Dict[int, str] = field(default_factory=dict)
    file_document: Any = None

    @property
    def paths(self) -> Tuple[str, ...]:
        return tuple(selection.display for selection in self.selections)

    def source_target(self, path: Union[str, Sequence[Any], None] = None) -> Any:
        """Return the selected object as constructed from the source text."""
        return self._view_target(path, self.source_document, use_output=False)

    def reloaded_target(self, path: Union[str, Sequence[Any], None] = None) -> Any:
        """Return the selected object from the SafeLoader read of the result."""
        return self._view_target(path, self.reloaded_document, use_output=True)

    @property
    def source_targets(self) -> Dict[str, Any]:
        return {
            selection.display: navigate_data(self.source_document, selection.segments)
            for selection in self.selections
        }

    @property
    def reloaded_targets(self) -> Dict[str, Any]:
        return {
            selection.display: navigate_data(
                self.reloaded_document,
                selection.output_segments or selection.segments,
            )
            for selection in self.selections
        }

    @property
    def targets(self) -> Dict[str, Any]:
        """Selected jobs according to the chosen identity strategy."""
        if self.identity == IDENTITY_SOURCE:
            return self.source_targets
        return self.reloaded_targets

    def target(self, path: Union[str, Sequence[Any], None] = None) -> Any:
        """Return one target job (the only selection when path is omitted)."""
        return self._view_target(path, None, use_output=self.identity != IDENTITY_SOURCE)

    def _view_target(self, path, document, use_output):
        if path is None:
            if len(self.selections) != 1:
                raise ProjectionError(
                    "result has %d selections; pass a business path"
                    % len(self.selections)
                )
            selection = self.selections[0]
        else:
            segments = parse_business_path(path)
            selection = None
            for candidate in self.selections:
                if candidate.segments == segments:
                    selection = candidate
                    break
            if selection is None:
                raise PathResolutionError(
                    "no projected selection matches path %r; selected: %s"
                    % (path, ", ".join(self.paths))
                )
        if document is None:
            if self.identity == IDENTITY_SOURCE:
                document = self.source_document
                use_output = False
            else:
                document = self.reloaded_document
                use_output = True
        segments = (
            selection.output_segments
            if use_output and selection.output_segments
            else selection.segments
        )
        return navigate_data(document, segments)

    def write(self, path: Union[str, Path], encoding: str = "utf-8") -> str:
        """Write the projected YAML text to path and return the path."""
        output_path = Path(path)
        output_path.write_text(self.text, encoding=encoding)
        return str(output_path)

    def __str__(self) -> str:
        return self.text


def parse_business_path(path: Union[str, Sequence[Any]]) -> Tuple[Any, ...]:
    """Parse a business path into segments.

    Examples:
        parse_business_path("jobs.deploy-prod") -> ('jobs', 'deploy-prod')
        parse_business_path("jobs['deploy.prod']") -> ('jobs', 'deploy.prod')
        parse_business_path("items[0]") -> ('items', 0)
        parse_business_path(("jobs", "deploy")) -> ('jobs', 'deploy')
    """
    if not isinstance(path, str):
        return tuple(path)
    text = path.strip()
    if text.startswith("$"):
        text = text[1:]
    segments: List[Any] = []
    index = 0
    length = len(text)
    backslash = chr(92)
    while index < length:
        char = text[index]
        if char == ".":
            index += 1
            continue
        if char == "[":
            close = text.find("]", index + 1)
            if close == -1:
                raise PathResolutionError(
                    "invalid business path %r: unterminated '['" % path
                )
            inner = text[index + 1:close].strip()
            if len(inner) >= 2 and inner[0] in ("'", '"') and inner[-1] == inner[0]:
                quote = inner[0]
                raw_key = inner[1:-1]
                raw_key = raw_key.replace(backslash + quote, quote)
                raw_key = raw_key.replace(backslash + backslash, backslash)
                segments.append(raw_key)
            elif inner.lstrip("-").isdigit():
                segments.append(int(inner))
            else:
                segments.append(inner)
            index = close + 1
            continue
        start = index
        while index < length and text[index] != "." and text[index] != "[":
            index += 1
        segments.append(text[start:index])
    return tuple(segments)


def navigate_data(document: Any, segments: Sequence[Any]) -> Any:
    """Navigate constructed Python data (dicts/lists) along segments."""
    current = document
    for segment in segments:
        if isinstance(current, dict):
            if segment in current:
                current = current[segment]
            elif isinstance(segment, int) and str(segment) in current:
                current = current[str(segment)]
            else:
                available = list(current.keys())[:20]
                raise PathResolutionError(
                    "business path segment %r not found in mapping (keys: %r)"
                    % (segment, available)
                )
        elif isinstance(current, (list, tuple)):
            index = segment if isinstance(segment, int) else int(segment)
            current = current[index]
        else:
            raise PathResolutionError(
                "cannot descend into %s with segment %r"
                % (type(current).__name__, segment)
            )
    return current


def resolve_path(root: Node, segments: Sequence[Any]) -> Node:
    """Resolve segments against a composed node tree.

    Repeated mapping keys resolve to the last matching value node, matching
    SafeLoader construction behavior.
    """
    node: Node = root
    for depth, segment in enumerate(segments):
        node = _descend_node(node, segment, segments, depth)
    return node


def _descend_node(
    node: Node, segment: Any, segments: Sequence[Any], depth: int
) -> Node:
    if isinstance(node, MappingNode):
        matches: List[Node] = []
        for key_node, value_node in node.value:
            key_value = key_node.value if isinstance(key_node, ScalarNode) else None
            if key_value == segment or (
                key_value is not None and key_value == str(segment)
            ):
                matches.append(value_node)
        if not matches:
            available = [
                key_node.value
                for key_node, _ in node.value
                if isinstance(key_node, ScalarNode)
            ]
            prefix = ".".join(str(part) for part in segments[:depth])
            raise PathResolutionError(
                "business path segment %r not found under %r; available keys: %r"
                % (segment, prefix, available)
            )
        return matches[-1]
    if isinstance(node, SequenceNode):
        if isinstance(segment, int):
            index = segment
        elif isinstance(segment, str) and segment.lstrip("-").isdigit():
            index = int(segment)
        else:
            raise PathResolutionError(
                "sequence path segment must be an integer index, got %r" % segment
            )
        try:
            return node.value[index]
        except IndexError:
            raise PathResolutionError(
                "sequence index %d out of range (length %d)"
                % (index, len(node.value))
            )
    raise PathResolutionError(
        "cannot descend into %s at segment %r"
        % (node.__class__.__name__, segment)
    )



def _iter_reachable_nodes(root: Node):
    seen_ids = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if id(node) in seen_ids:
            continue
        seen_ids.add(id(node))
        yield node
        if isinstance(node, MappingNode):
            for key_node, value_node in node.value:
                stack.append(key_node)
                stack.append(value_node)
        elif isinstance(node, SequenceNode):
            stack.extend(node.value)


def _duplicate_key_problems(root: Node) -> List[Any]:
    problems = []
    for node in _iter_reachable_nodes(root):
        if not isinstance(node, MappingNode):
            continue
        seen_keys: Dict[Any, bool] = {}
        for key_node, _ in node.value:
            key_identity = (
                ("scalar", key_node.tag, key_node.value)
                if isinstance(key_node, ScalarNode)
                else ("node", id(key_node))
            )
            if key_identity in seen_keys:
                problems.append(key_identity)
            else:
                seen_keys[key_identity] = True
    return problems


def _dedupe_pairs(
    pairs: List[Tuple[Node, Node]], policy: str
) -> List[Tuple[Node, Node]]:
    """Collapse repeated mapping pairs according to the duplicate policy."""
    from .constructor import SafeConstructor

    constructor = SafeConstructor()
    seen: Dict[Any, int] = {}
    result: List[Tuple[Node, Node]] = []
    for pair in pairs:
        key_node = pair[0]
        if isinstance(key_node, ScalarNode):
            try:
                key_value = constructor.construct_object(key_node)
                hash(key_value)
                identity: Any = ("value", key_value)
            except Exception:
                identity = ("node", id(key_node))
        else:
            identity = ("node", id(key_node))
        if identity not in seen:
            seen[identity] = len(result)
            result.append(pair)
        elif policy == DUPLICATE_LAST_WINS:
            # Keep the first key position but the last pair's value, matching
            # the order/value semantics of SafeLoader's constructed mapping.
            result[seen[identity]] = pair
    return result


def _clone_with_duplicate_policy(
    root: Node, policy: str, anchor_names: Dict[int, str]
) -> Tuple[Node, Dict[int, str]]:
    """Clone the graph (preserving sharing/cycles) with deduped mappings."""
    id_map: Dict[int, Node] = {}
    cloned_anchor_names: Dict[int, str] = {}

    def remember(source: Node, clone: Node) -> Node:
        id_map[id(source)] = clone
        name = anchor_names.get(id(source))
        if name is not None:
            cloned_anchor_names[id(clone)] = name
        return clone

    def clone(node: Node) -> Node:
        cached = id_map.get(id(node))
        if cached is not None:
            return cached
        if isinstance(node, ScalarNode):
            return remember(
                node,
                ScalarNode(
                    node.tag,
                    node.value,
                    node.start_mark,
                    node.end_mark,
                    node.style,
                ),
            )
        if isinstance(node, SequenceNode):
            clone_node = remember(
                node,
                SequenceNode(
                    node.tag,
                    [],
                    node.start_mark,
                    node.end_mark,
                    node.flow_style,
                ),
            )
            clone_node.value = [clone(child) for child in node.value]
            return clone_node
        if isinstance(node, MappingNode):
            clone_node = remember(
                node,
                MappingNode(
                    node.tag,
                    [],
                    node.start_mark,
                    node.end_mark,
                    node.flow_style,
                ),
            )
            pairs = node.value
            if policy in (DUPLICATE_LAST_WINS, DUPLICATE_FIRST_WINS):
                pairs = _dedupe_pairs(pairs, policy)
            clone_node.value = [(clone(key), clone(value)) for key, value in pairs]
            return clone_node
        return node

    return clone(root), cloned_anchor_names


def _inline_expand(root: Node) -> Node:
    """Expand shared references into per-occurrence copies.

    A node currently being expanded is memoized as a placeholder so genuine
    cycles close over the same in-progress container and stay cyclic.
    """

    def expand(node: Node, active: Dict[int, Node]) -> Node:
        if isinstance(node, ScalarNode):
            return ScalarNode(
                node.tag,
                node.value,
                node.start_mark,
                node.end_mark,
                node.style,
            )
        active_placeholder = active.get(id(node))
        if active_placeholder is not None:
            return active_placeholder
        if isinstance(node, SequenceNode):
            new_node = SequenceNode(
                node.tag, [], node.start_mark, node.end_mark, node.flow_style
            )
            active[id(node)] = new_node
            new_node.value = [expand(child, active) for child in node.value]
            active.pop(id(node), None)
            return new_node
        if isinstance(node, MappingNode):
            new_node = MappingNode(
                node.tag, [], node.start_mark, node.end_mark, node.flow_style
            )
            active[id(node)] = new_node
            new_node.value = [
                (expand(key, active), expand(value, active))
                for key, value in node.value
            ]
            active.pop(id(node), None)
            return new_node
        return node

    return expand(root, {})


def render_projection(
    node: Node,
    *,
    anchor_names: Optional[Dict[int, str]] = None,
    indent: int = 2,
    width: int = 80,
    allow_unicode: bool = True,
    line_break: Optional[str] = None,
    explicit_start: bool = False,
) -> str:
    """Serialize a projected node tree to YAML text.

    Nodes reached more than once receive anchors (using the original anchor
    names when supplied) and back references become aliases, so shared graph
    structure and cycles are emitted correctly.
    """
    dumper = _ProjectionDumper(
        io.StringIO(),
        anchor_names,
        indent=indent,
        width=width,
        allow_unicode=allow_unicode,
        line_break=line_break,
        explicit_start=explicit_start,
    )
    stream = dumper.stream
    try:
        dumper.open()
        dumper.serialize(node)
        dumper.close()
    finally:
        dumper.dispose()
    text = stream.getvalue()
    if text and text[-1:] != chr(10):
        text += chr(10)
    return text


def safe_load_text(text: str) -> Any:
    """Independently read YAML text with the stock SafeLoader."""
    loader = SafeLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def safe_load_file(path: Union[str, Path]) -> Any:
    """Independently read a YAML file with the stock SafeLoader."""
    loader = SafeLoader(Path(path).read_text(encoding="utf-8"))
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()



class _AnchorTrackingSafeLoader(SafeLoader):
    """SafeLoader recording the original anchor name of each anchored node."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.projection_anchor_names: Dict[int, str] = {}

    def _record(self, node: Node, anchor: Optional[str]) -> Node:
        if anchor is not None:
            self.projection_anchor_names[id(node)] = anchor
        return node

    def compose_scalar_node(self, anchor: Optional[str]) -> Node:
        return self._record(super().compose_scalar_node(anchor), anchor)

    def compose_sequence_node(self, anchor: Optional[str]) -> Node:
        return self._record(super().compose_sequence_node(anchor), anchor)

    def compose_mapping_node(self, anchor: Optional[str]) -> Node:
        return self._record(super().compose_mapping_node(anchor), anchor)


class _ProjectionDumper(Emitter, Serializer, Resolver):
    """Node serializer that can reuse the source anchor names."""

    def __init__(
        self,
        stream: Any,
        anchor_names: Optional[Dict[int, str]] = None,
        *,
        indent: int = 2,
        width: int = 80,
        allow_unicode: bool = True,
        line_break: Optional[str] = None,
        explicit_start: bool = False,
    ) -> None:
        Emitter.__init__(
            self,
            stream,
            indent=indent,
            width=width,
            allow_unicode=allow_unicode,
            line_break=line_break,
        )
        Serializer.__init__(self, explicit_start=explicit_start)
        Resolver.__init__(self)
        self._projection_anchor_names = dict(anchor_names or {})

    def generate_anchor(self, node: Node) -> str:
        name = self._projection_anchor_names.get(id(node))
        if name:
            used = {
                anchor for anchor in self.anchors.values() if isinstance(anchor, str)
            }
            candidate = name
            suffix = 1
            while candidate in used:
                candidate = "%s_%d" % (name, suffix)
                suffix += 1
            return candidate
        return super().generate_anchor(node)


def _coerce_text(stream: Any) -> str:
    if isinstance(stream, str):
        return stream
    if isinstance(stream, bytes):
        return stream.decode("utf-8")
    if hasattr(stream, "read"):
        data = stream.read()
        if isinstance(data, bytes):
            return data.decode("utf-8")
        if isinstance(data, str):
            return data
    raise ProjectionError("unsupported YAML source: %r" % type(stream))


def _normalize_identity(value: str) -> str:
    if not isinstance(value, str):
        raise ProjectionError(
            "identity strategy must be a string, got %r" % type(value)
        )
    try:
        return _IDENTITY_ALIASES[value.lower().replace("-", "_")]
    except KeyError:
        raise ProjectionError(
            "unknown identity strategy %r; expected %r or %r"
            % (value, IDENTITY_SOURCE, IDENTITY_RELOADED)
        )


def _normalize_duplicate_policy(value: str) -> str:
    if not isinstance(value, str):
        raise ProjectionError(
            "duplicate_keys policy must be a string, got %r" % type(value)
        )
    try:
        return _DUPLICATE_ALIASES[value.lower().replace("-", "_")]
    except KeyError:
        raise ProjectionError(
            "unknown duplicate_keys policy %r; expected one of %r"
            % (value, sorted(set(_DUPLICATE_ALIASES.values())))
        )


def _normalize_alias_policy(value: str) -> str:
    if not isinstance(value, str):
        raise ProjectionError(
            "aliases policy must be a string, got %r" % type(value)
        )
    try:
        return _ALIAS_ALIASES[value.lower().replace("-", "_")]
    except KeyError:
        raise ProjectionError(
            "unknown aliases policy %r; expected %r or %r"
            % (value, ALIAS_GRAPH, ALIAS_INLINE)
        )


def _normalize_selectors(paths: Any) -> List[Any]:
    if isinstance(paths, str):
        return [paths]
    if isinstance(paths, tuple):
        # A tuple is one raw segment sequence, e.g. ("jobs", "deploy").
        return [paths]
    return list(paths)


def _dedupe_and_prefix_filter(
    selectors: Sequence[Any],
) -> List[Tuple[Any, Tuple[Any, ...]]]:
    """Parse selectors, drop exact duplicates and paths covered by a prefix."""
    parsed: List[Tuple[Any, Tuple[Any, ...]]] = []
    seen: set = set()
    for raw in selectors:
        segments = parse_business_path(raw)
        if segments in seen:
            continue
        seen.add(segments)
        parsed.append((raw, segments))
    kept: List[Tuple[Any, Tuple[Any, ...]]] = []
    for index, (raw, segments) in enumerate(parsed):
        covered = False
        for other_index, (_, other_segments) in enumerate(parsed):
            if index != other_index and len(other_segments) < len(segments):
                if segments[: len(other_segments)] == other_segments:
                    covered = True
                    break
        if not covered:
            kept.append((raw, segments))
    return kept


def _build_projected_root(root: Node, selections: List[PathSelection]) -> Node:
    """Prune root to the selected branches, preserving source pair order.

    Container nodes along the paths are recreated as pruned copies; key nodes
    and the selected leaf subtrees (with their full alias/cycle graph) are
    reused by identity.
    """
    entries = [(selection.segments, index) for index, selection in enumerate(selections)]

    def prune(
        node: Node,
        remaining: List[Tuple[Tuple[Any, ...], int]],
        out_prefix: Tuple[Any, ...],
    ) -> Node:
        terminal_indices = [index for segments, index in remaining if not segments]
        if terminal_indices:
            for index in terminal_indices:
                selections[index].output_segments = out_prefix
            return node

        if isinstance(node, MappingNode):
            needed: Dict[Any, List[Tuple[Tuple[Any, ...], int]]] = {}
            for segments, index in remaining:
                needed.setdefault(segments[0], []).append((segments[1:], index))
            pairs = []
            for key_node, value_node in node.value:
                key_value = key_node.value if isinstance(key_node, ScalarNode) else None
                matched_segment = None
                for segment in needed:
                    if key_value == segment or (
                        key_value is not None and key_value == str(segment)
                    ):
                        matched_segment = segment
                        break
                if matched_segment is None:
                    continue
                output_key = key_value if key_value is not None else str(matched_segment)
                pruned_value = prune(
                    value_node,
                    needed[matched_segment],
                    out_prefix + (output_key,),
                )
                pairs.append((key_node, pruned_value))
            return MappingNode(
                node.tag,
                pairs,
                node.start_mark,
                node.end_mark,
                node.flow_style,
            )

        if isinstance(node, SequenceNode):
            needed_indices: Dict[int, List[Tuple[Tuple[Any, ...], int]]] = {}
            for segments, index in remaining:
                segment = segments[0]
                sequence_index = segment if isinstance(segment, int) else int(segment)
                needed_indices.setdefault(sequence_index, []).append(
                    (segments[1:], index)
                )
            items = []
            output_index = 0
            for source_index, child_node in enumerate(node.value):
                if source_index not in needed_indices:
                    continue
                pruned_child = prune(
                    child_node,
                    needed_indices[source_index],
                    out_prefix + (output_index,),
                )
                items.append(pruned_child)
                output_index += 1
            return SequenceNode(
                node.tag,
                items,
                node.start_mark,
                node.end_mark,
                node.flow_style,
            )

        return node

    return prune(root, entries, ())



def project_yaml(
    stream: Any,
    paths: Union[str, Sequence[Any]],
    *,
    identity: str = IDENTITY_RELOADED,
    duplicate_keys: str = DUPLICATE_KEEP,
    aliases: str = ALIAS_GRAPH,
    indent: int = 2,
    width: int = 80,
    allow_unicode: bool = True,
    line_break: Optional[str] = None,
    explicit_start: bool = False,
) -> ProjectionResult:
    """Project YAML text/bytes/file-like stream to the given business paths.

    See the module documentation for the semantics of identity,
    duplicate_keys and aliases.
    """
    identity_strategy = _normalize_identity(identity)
    duplicate_policy = _normalize_duplicate_policy(duplicate_keys)
    alias_policy = _normalize_alias_policy(aliases)

    source_text = _coerce_text(stream)

    tracker = _AnchorTrackingSafeLoader(source_text)
    try:
        root = tracker.get_single_node()
    finally:
        tracker.dispose()
    if root is None:
        raise ProjectionError("cannot project an empty YAML document")
    anchor_names = dict(tracker.projection_anchor_names)

    # Independent SafeLoader construction of the source for identity views.
    source_document = safe_load_text(source_text)

    selectors = _dedupe_and_prefix_filter(_normalize_selectors(paths))
    if not selectors:
        raise ProjectionError("at least one business path must be selected")

    selections: List[PathSelection] = []
    for raw_selector, segments in selectors:
        target_node = resolve_path(root, segments)
        display = (
            raw_selector
            if isinstance(raw_selector, str)
            else ".".join(str(part) for part in segments)
        )
        selections.append(
            PathSelection(
                selector=raw_selector,
                segments=segments,
                display=display,
                node=target_node,
            )
        )

    projected_root = _build_projected_root(root, selections)

    render_root: Node = projected_root
    render_anchors = anchor_names

    if duplicate_policy == DUPLICATE_ERROR:
        problems = _duplicate_key_problems(projected_root)
        if problems:
            raise ProjectionError(
                "duplicate keys are forbidden by duplicate_keys='error': %r"
                % (problems[0],)
            )
    elif duplicate_policy in (DUPLICATE_LAST_WINS, DUPLICATE_FIRST_WINS):
        render_root, render_anchors = _clone_with_duplicate_policy(
            projected_root, duplicate_policy, anchor_names
        )

    if alias_policy == ALIAS_INLINE:
        render_root = _inline_expand(render_root)
        render_anchors = {}

    text = render_projection(
        render_root,
        anchor_names=render_anchors,
        indent=indent,
        width=width,
        allow_unicode=allow_unicode,
        line_break=line_break,
        explicit_start=explicit_start,
    )

    # The mandatory independent read with the original SafeLoader.
    reloaded_document = safe_load_text(text)

    return ProjectionResult(
        text=text,
        node=render_root,
        selections=tuple(selections),
        source_document=source_document,
        reloaded_document=reloaded_document,
        identity=identity_strategy,
        duplicate_keys=duplicate_policy,
        aliases=alias_policy,
        anchor_names=render_anchors,
    )


#: Short alias for project_yaml.
project = project_yaml


def project_file(
    input_path: Union[str, Path],
    paths: Union[str, Sequence[Any]],
    output_path: Union[str, Path, None] = None,
    *,
    encoding: str = "utf-8",
    verify_file_read: bool = True,
    **kwargs: Any,
) -> ProjectionResult:
    """Read a YAML file, project it, optionally write the result to a file.

    When output_path is given the projected text is written there and the
    file is read back independently with SafeLoader (unless
    verify_file_read is false); the reloaded document is exposed as
    ProjectionResult.file_document.
    """
    source_path = Path(input_path)
    source_text = source_path.read_text(encoding=encoding)
    result = project_yaml(source_text, paths, **kwargs)
    if output_path is not None:
        result.write(output_path, encoding=encoding)
        if verify_file_read:
            result.file_document = safe_load_file(output_path)
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Command-line entry point: python -m yaml.projection."""
    parser = argparse.ArgumentParser(
        prog="python -m yaml.projection",
        description=(
            "Trim a YAML document to the selected business paths, keeping "
            "alias-reachable definitions and emitting a SafeLoader-readable "
            "document."
        ),
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="input YAML file (defaults to standard input)",
    )
    parser.add_argument(
        "-o", "--output",
        help="write the projected YAML to this file (defaults to stdout)",
    )
    parser.add_argument(
        "-s", "--select",
        action="append",
        default=[],
        metavar="PATH",
        help="business path to keep, e.g. jobs.deploy-prod; repeatable",
    )
    parser.add_argument(
        "--identity",
        choices=[IDENTITY_SOURCE, IDENTITY_RELOADED],
        default=IDENTITY_RELOADED,
        help="object identity strategy for in-memory targets (default: reloaded)",
    )
    parser.add_argument(
        "--duplicate-keys",
        choices=[
            DUPLICATE_KEEP,
            DUPLICATE_LAST_WINS,
            DUPLICATE_FIRST_WINS,
            DUPLICATE_ERROR,
        ],
        default=DUPLICATE_KEEP,
        help="policy for repeated mapping keys in the output (default: keep)",
    )
    parser.add_argument(
        "--aliases",
        choices=[ALIAS_GRAPH, ALIAS_INLINE],
        default=ALIAS_GRAPH,
        help="alias graph handling (default: graph preserves anchors/aliases)",
    )
    parser.add_argument(
        "--indent", type=int, default=2, help="emitter indent (default: 2)"
    )
    parser.add_argument(
        "--width", type=int, default=80, help="emitter width (default: 80)"
    )
    parser.add_argument(
        "--ascii",
        action="store_true",
        help="escape non-ASCII characters in the output",
    )

    args = parser.parse_args(argv)
    if not args.select:
        parser.error("at least one --select PATH is required")

    projection_kwargs = dict(
        identity=args.identity,
        duplicate_keys=args.duplicate_keys,
        aliases=args.aliases,
        indent=args.indent,
        width=args.width,
        allow_unicode=not args.ascii,
    )

    try:
        if args.input is not None:
            result = project_file(
                args.input,
                args.select,
                output_path=args.output,
                **projection_kwargs,
            )
        else:
            source_text = sys.stdin.read()
            result = project_yaml(source_text, args.select, **projection_kwargs)
            if args.output is not None:
                result.write(args.output)
                result.file_document = safe_load_file(args.output)

        if args.output is None:
            sys.stdout.write(result.text)
        else:
            byte_count = len(result.text.encode("utf-8"))
            print(
                "projected %d selection(s) to %s (%d bytes); SafeLoader reload OK"
                % (len(result.selections), args.output, byte_count),
                file=sys.stderr,
            )
    except ProjectionError as exc:
        print("yaml-projection: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
