"""Functions that expose information about templates that might be
interesting for introspection.
"""

from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
import typing as t

from . import nodes
from .compiler import CodeGenerator
from .compiler import Frame
from .exceptions import TemplateNotFound
from .loaders import BaseLoader
from .loaders import ChoiceLoader
from .loaders import PrefixLoader

if t.TYPE_CHECKING:
    from .environment import Environment


_ref_types = (nodes.Extends, nodes.FromImport, nodes.Import, nodes.Include)
_RefType = nodes.Extends | nodes.FromImport | nodes.Import | nodes.Include


@dataclass(frozen=True)
class TemplateReference:
    """A static or deferred reference from one template to another."""

    source: str
    target: str | None
    reference_type: str
    lineno: int
    static: bool
    resolved: bool
    candidates: tuple[str, ...] = ()
    ignore_missing: bool = False
    expression_type: str | None = None
    is_cycle: bool = False


@dataclass
class TemplateGraph:
    """The templates and references reachable from one template entry."""

    entry: str
    nodes: set[str] = field(default_factory=set)
    edges: list[TemplateReference] = field(default_factory=list)
    unresolved: dict[str, list[TemplateReference]] = field(default_factory=dict)
    deferred: list[TemplateReference] = field(default_factory=list)
    cycles: list[list[str]] = field(default_factory=list)
    runtime_names: dict[str, str] = field(default_factory=dict)

    def references_for(self, template_name: str) -> list[TemplateReference]:
        return [edge for edge in self.edges if edge.source == template_name]

    def has_cycle(self) -> bool:
        return bool(self.cycles)


@dataclass(frozen=True)
class _ResolvedTemplate:
    source: str
    runtime_name: str
    filename: str | None


def _resolve_template(
    environment: "Environment",
    name: str,
    loader: BaseLoader | None = None,
) -> _ResolvedTemplate:
    loader = environment.loader if loader is None else loader

    if isinstance(loader, ChoiceLoader):
        for choice in loader.loaders:
            try:
                return _resolve_template(environment, name, choice)
            except TemplateNotFound:
                continue
        raise TemplateNotFound(name)

    if isinstance(loader, PrefixLoader):
        child_loader, local_name = loader.get_loader(name)
        try:
            resolved = _resolve_template(environment, local_name, child_loader)
        except TemplateNotFound as e:
            raise TemplateNotFound(name) from e
        return _ResolvedTemplate(
            resolved.source, resolved.runtime_name, resolved.filename
        )

    source, filename, _ = loader.get_source(environment, name)
    return _ResolvedTemplate(source, name, filename)


def _static_names(template: nodes.Expr) -> tuple[list[str], bool]:
    if isinstance(template, nodes.Const):
        if isinstance(template.value, str):
            return [template.value], True
        if isinstance(template.value, (tuple, list)):
            names = [name for name in template.value if isinstance(name, str)]
            return names, len(names) == len(template.value)
        return [], False

    if isinstance(template, (nodes.Tuple, nodes.List)):
        names = []
        static = True
        for item in template.items:
            if isinstance(item, nodes.Const) and isinstance(item.value, str):
                names.append(item.value)
            else:
                static = False
        return names, static

    return [], False


def _reference(
    source: str,
    node: _RefType,
    *,
    target: str | None,
    static: bool,
    resolved: bool,
    candidates: t.Sequence[str] = (),
) -> TemplateReference:
    return TemplateReference(
        source=source,
        target=target,
        reference_type=type(node).__name__,
        lineno=node.lineno,
        static=static,
        resolved=resolved,
        candidates=tuple(candidates),
        ignore_missing=isinstance(node, nodes.Include) and node.ignore_missing,
        expression_type=type(node.template).__name__,
    )


def _strongly_connected_components(
    nodes: t.Iterable[str], edges: t.Sequence[TemplateReference]
) -> list[list[str]]:
    graph: dict[str, set[str]] = {name: set() for name in nodes}
    for edge in edges:
        if edge.resolved and edge.target is not None:
            graph[edge.source].add(edge.target)

    index = 0
    stack: list[str] = []
    on_stack = set()
    indices: dict[str, int] = {}
    low_links: dict[str, int] = {}
    components: list[list[str]] = []

    for node_name in graph:
        if node_name not in indices:
            work = [(node_name, iter(graph[node_name]))]
            indices[node_name] = index
            low_links[node_name] = index
            index += 1
            stack.append(node_name)
            on_stack.add(node_name)

            while work:
                current, neighbors = work[-1]
                try:
                    neighbor = next(neighbors)
                except StopIteration:
                    if low_links[current] == indices[current]:
                        component = []
                        while True:
                            member = stack.pop()
                            on_stack.remove(member)
                            component.append(member)
                            if member == current:
                                break
                        components.append(sorted(component))
                    work.pop()
                    if work:
                        parent = work[-1][0]
                        low_links[parent] = min(low_links[parent], low_links[current])
                    continue

                if neighbor not in indices:
                    indices[neighbor] = index
                    low_links[neighbor] = index
                    index += 1
                    stack.append(neighbor)
                    on_stack.add(neighbor)
                    work.append((neighbor, iter(graph[neighbor])))
                elif neighbor in on_stack:
                    low_links[current] = min(low_links[current], indices[neighbor])

    return [
        component
        for component in components
        if len(component) > 1
        or (len(component) == 1 and component[0] in graph[component[0]])
    ]


def find_template_graph(environment: "Environment", entry: str) -> TemplateGraph:
    """Build a source-only graph of statically reachable template references.

    .. versionadded:: 3.2

    Template names are joined with :meth:`Environment.join_path` using the
    runtime name of the parent template, then resolved through the
    environment's loader. This makes ``ChoiceLoader`` and ``PrefixLoader``
    decisions visible without rendering a template or executing a filter.
    Dynamic expressions are recorded as deferred instead of guessed. Static
    names inside a deferred candidate list are still resolved when possible.
    """
    if environment.loader is None:
        raise TypeError("no loader for this environment specified")

    graph = TemplateGraph(entry=entry)
    pending = [entry]
    seen: set[str] = set()

    while pending:
        template_name = pending.pop()
        if template_name in seen:
            continue
        seen.add(template_name)
        graph.nodes.add(template_name)

        resolved_template = _resolve_template(environment, template_name)
        graph.runtime_names[template_name] = resolved_template.runtime_name
        ast = environment.parse(
            resolved_template.source,
            resolved_template.runtime_name,
            resolved_template.filename,
        )

        for node in ast.find_all(_ref_types):
            raw_names, entirely_static = _static_names(node.template)
            supports_candidates = isinstance(node, nodes.Include)
            static_names = raw_names if supports_candidates else raw_names[:1]
            joined_names = [
                environment.join_path(name, resolved_template.runtime_name)
                for name in static_names
            ]
            selected_name: str | None = None
            selected_template: _ResolvedTemplate | None = None

            for joined_name in joined_names:
                try:
                    selected_template = _resolve_template(environment, joined_name)
                    selected_name = joined_name
                    break
                except TemplateNotFound:
                    continue

            if not supports_candidates and not isinstance(
                node.template, nodes.Const
            ):
                deferred = _reference(
                    template_name,
                    node,
                    target=None,
                    static=entirely_static,
                    resolved=False,
                    candidates=joined_names,
                )
                graph.edges.append(deferred)
                graph.deferred.append(deferred)
                continue

            if not entirely_static or (
                not static_names and not supports_candidates
            ):
                deferred = _reference(
                    template_name,
                    node,
                    target=selected_name,
                    static=False,
                    resolved=False,
                    candidates=joined_names,
                )
                graph.edges.append(deferred)
                graph.deferred.append(deferred)
                continue

            if selected_name is None or selected_template is None:
                target_name = joined_names[0] if joined_names else None
                reference = _reference(
                    template_name,
                    node,
                    target=target_name,
                    static=True,
                    resolved=False,
                    candidates=joined_names,
                )
                graph.edges.append(reference)
                if target_name is not None:
                    graph.unresolved.setdefault(target_name, []).append(reference)
                continue

            reference = _reference(
                template_name,
                node,
                target=selected_name,
                static=True,
                resolved=True,
                candidates=joined_names,
            )
            graph.edges.append(reference)

            if selected_name not in seen:
                pending.append(selected_name)

    graph.cycles = _strongly_connected_components(graph.nodes, graph.edges)
    cyclic_nodes = {name for cycle in graph.cycles for name in cycle}
    for index, edge in enumerate(graph.edges):
        if edge.target in cyclic_nodes and edge.source in cyclic_nodes:
            graph.edges[index] = replace(edge, is_cycle=True)

    return graph


get_template_graph = find_template_graph


class TrackingCodeGenerator(CodeGenerator):
    """We abuse the code generator for introspection."""

    def __init__(self, environment: "Environment") -> None:
        super().__init__(environment, "<introspection>", "<introspection>")
        self.undeclared_identifiers: set[str] = set()

    def write(self, x: str) -> None:
        """Don't write."""

    def enter_frame(self, frame: Frame) -> None:
        """Remember all undeclared identifiers."""
        super().enter_frame(frame)

        for _, (action, param) in frame.symbols.loads.items():
            if action == "resolve" and param not in self.environment.globals:
                self.undeclared_identifiers.add(param)


def find_undeclared_variables(ast: nodes.Template) -> set[str]:
    """Returns a set of all variables in the AST that will be looked up from
    the context at runtime.  Because at compile time it's not known which
    variables will be used depending on the path the execution takes at
    runtime, all variables are returned.

    >>> from jinja2 import Environment, meta
    >>> env = Environment()
    >>> ast = env.parse('{% set foo = 42 %}{{ bar + foo }}')
    >>> meta.find_undeclared_variables(ast) == {'bar'}
    True

    .. admonition:: Implementation

       Internally the code generator is used for finding undeclared variables.
       This is good to know because the code generator might raise a
       :exc:`TemplateAssertionError` during compilation and as a matter of
       fact this function can currently raise that exception as well.
    """
    codegen = TrackingCodeGenerator(ast.environment)  # type: ignore
    codegen.visit(ast)
    return codegen.undeclared_identifiers


def find_referenced_templates(ast: nodes.Template) -> t.Iterator[str | None]:
    """Finds all the referenced templates from the AST.  This will return an
    iterator over all the hardcoded template extensions, inclusions and
    imports.  If dynamic inheritance or inclusion is used, `None` will be
    yielded.

    >>> from jinja2 import Environment, meta
    >>> env = Environment()
    >>> ast = env.parse('{% extends "layout.html" %}{% include helper %}')
    >>> list(meta.find_referenced_templates(ast))
    ['layout.html', None]

    This function is useful for dependency tracking.  For example if you want
    to rebuild parts of the website after a layout template has changed.
    """
    template_name: t.Any

    for node in ast.find_all(_ref_types):
        template: nodes.Expr = node.template  # type: ignore

        if not isinstance(template, nodes.Const):
            # a tuple with some non consts in there
            if isinstance(template, (nodes.Tuple, nodes.List)):
                for template_name in template.items:
                    # something const, only yield the strings and ignore
                    # non-string consts that really just make no sense
                    if isinstance(template_name, nodes.Const):
                        if isinstance(template_name.value, str):
                            yield template_name.value
                    # something dynamic in there
                    else:
                        yield None
            # something dynamic we don't know about here
            else:
                yield None
            continue
        # constant is a basestring, direct template name
        if isinstance(template.value, str):
            yield template.value
        # a tuple or list (latter *should* not happen) made of consts,
        # yield the consts that are strings.  We could warn here for
        # non string values
        elif isinstance(node, nodes.Include) and isinstance(
            template.value, (tuple, list)
        ):
            for template_name in template.value:
                if isinstance(template_name, str):
                    yield template_name
        # something else we don't care about, we could warn here
        else:
            yield None
