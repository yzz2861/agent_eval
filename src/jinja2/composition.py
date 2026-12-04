"""Explicit, ordered composition of template segment sources.

The composition keeps Jinja's native block runtime.  Each source contributes
the block functions it defines, and the functions for one block are arranged
in business priority order.  A block's super() call moves to the next
lower-priority source in that stack, so scoped blocks, escaping, nested
blocks, and super.super() continue to use the normal Jinja rules.
"""

from __future__ import annotations

import asyncio
import typing as t
from collections.abc import Mapping
from types import CodeType

from .environment import Environment
from .environment import Template
from .exceptions import TemplateError
from .nodes import Template as TemplateNode
from .runtime import Context

BlockFunction = t.Callable[[Context], t.Iterator[str]]
SourceTemplate = str | Template | TemplateNode
InlineSource = str | TemplateNode | Template


class CompositionError(TemplateError):
    """Base class for errors while composing segment sources."""


class CompositionConfigurationError(CompositionError, ValueError):
    """A segment source or priority configuration is invalid."""


class CompositionCycleError(CompositionError):
    """A cycle was found in segment source references before rendering."""

    def __init__(self, cycle: t.Sequence[str]) -> None:
        self.cycle: tuple[str, ...] = tuple(cycle)
        chain = " -> ".join([*self.cycle, self.cycle[0]])
        super().__init__(
            "Circular segment source chain detected before rendering: " + chain
        )


class SegmentSource:
    """A named source that contributes one or more template blocks.

    template is a loader template name, a compiled Template, or a parsed
    template AST.  Use source for inline Jinja source or an AST that should
    be compiled by the composition environment.

    depends_on records explicit references between sources.  It is used for
    pre-render cycle detection and diagnostics; block overrides themselves
    are ordered by the composition priority sequence.
    """

    def __init__(
        self,
        name: str,
        template: SourceTemplate | None = None,
        *,
        source: InlineSource | None = None,
        depends_on: t.Sequence[str] = (),
    ) -> None:
        if not isinstance(name, str) or not name:
            raise CompositionConfigurationError(
                "A segment source name must be a non-empty string."
            )
        if template is None and source is None:
            raise CompositionConfigurationError(
                f"Segment source {name!r} must provide a template or source."
            )
        if template is not None and source is not None:
            raise CompositionConfigurationError(
                f"Segment source {name!r} cannot provide both template and source."
            )

        self.name = name
        self.template = template
        self.source = source
        self.depends_on = tuple(depends_on)

    def resolve(self, environment: Environment) -> Template:
        """Compile or load this source with the composition environment."""
        if self.source is not None:
            return _compile_segment_template(environment, self.source, self.name)

        template = self.template
        if template is None:
            raise CompositionConfigurationError(
                f"Segment source {self.name!r} has no template to resolve."
            )
        if isinstance(template, str):
            return environment.get_template(template)
        return _compile_segment_template(environment, template, self.name)

    def __repr__(self) -> str:
        return f"<SegmentSource {self.name!r}>"


SourceInput = SegmentSource | SourceTemplate
SourceCollection = t.Iterable[SegmentSource] | Mapping[str, SourceInput]


class BlockLayer(t.NamedTuple):
    """One source's implementation of a named block."""

    source: str
    block: str
    function: BlockFunction


class SegmentComposition:
    """An ordered, renderable composition of segment sources.

    Priority is ordered from highest business precedence to lowest.  The last
    source is the base skeleton and supplies the root template.  For every
    block, the runtime stack contains the contributing sources in that same
    priority order.
    """

    def __init__(
        self,
        environment: Environment,
        sources: SourceCollection,
        priority: t.Sequence[str] | None = None,
    ) -> None:
        self.environment = environment
        self.sources: tuple[SegmentSource, ...] = self._coerce_sources(sources)

        source_names = tuple(source.name for source in self.sources)
        if len(source_names) != len(set(source_names)):
            duplicates = sorted(
                name for name in source_names if source_names.count(name) > 1
            )
            raise CompositionConfigurationError(
                f"Segment source names must be unique; duplicates: {duplicates}."
            )

        if priority is None:
            self.priority: tuple[str, ...] = source_names
        else:
            self.priority = tuple(priority)
            if not self.priority:
                raise CompositionConfigurationError("Segment priority is empty.")
            if len(self.priority) != len(set(self.priority)):
                raise CompositionConfigurationError(
                    "Segment priority must not contain duplicate source names."
                )
            if set(self.priority) != set(source_names):
                missing = sorted(set(source_names) - set(self.priority))
                unknown = sorted(set(self.priority) - set(source_names))
                details = []
                if missing:
                    details.append(f"missing from priority: {missing}")
                if unknown:
                    details.append(f"not defined as sources: {unknown}")
                raise CompositionConfigurationError(
                    "Priority must name every segment source exactly once; "
                    + "; ".join(details)
                    + "."
                )

        self._source_by_name = {source.name: source for source in self.sources}
        self._validate_dependency_graph()

        self.templates: dict[str, Template] = {
            name: self._source_by_name[name].resolve(environment)
            for name in self.priority
        }
        self.root = self.templates[self.priority[-1]]
        self.block_layers: dict[str, tuple[BlockLayer, ...]] = (
            self._build_block_layers()
        )
        self._validate_block_stacks()

    @staticmethod
    def _coerce_sources(sources: SourceCollection) -> tuple[SegmentSource, ...]:
        if isinstance(sources, Mapping):
            coerced: list[SegmentSource] = []
            for name, source in sources.items():
                if isinstance(source, SegmentSource):
                    if source.name != name:
                        raise CompositionConfigurationError(
                            f"Mapping key {name!r} does not match source name "
                            f"{source.name!r}."
                        )
                    coerced.append(source)
                elif isinstance(source, (str, Template, TemplateNode)):
                    coerced.append(SegmentSource(name, template=source))
                else:
                    raise CompositionConfigurationError(
                        f"Unsupported segment source for {name!r}: {type(source)!r}."
                    )
            return tuple(coerced)

        coerced = tuple(sources)
        for source in coerced:
            if not isinstance(source, SegmentSource):
                raise CompositionConfigurationError(
                    "Iterable sources must be SegmentSource instances; got "
                    f"{type(source)!r}."
                )
        return coerced

    def _validate_dependency_graph(self) -> None:
        graph = {source.name: tuple(source.depends_on) for source in self.sources}
        for source_name, dependencies in graph.items():
            for dependency in dependencies:
                if dependency not in graph:
                    raise CompositionConfigurationError(
                        f"Segment source {source_name!r} depends on unknown "
                        f"source {dependency!r}."
                    )

        cycle = _find_dependency_cycle(graph)
        if cycle is not None:
            raise CompositionCycleError(cycle)

    def _build_block_layers(self) -> dict[str, tuple[BlockLayer, ...]]:
        block_names: set[str] = set()
        for template in self.templates.values():
            block_names.update(template.blocks)

        layers_by_block: dict[str, tuple[BlockLayer, ...]] = {}
        for block_name in sorted(block_names):
            layers: list[BlockLayer] = []
            for source_name in self.priority:
                function = self.templates[source_name].blocks.get(block_name)
                if function is not None:
                    layers.append(BlockLayer(source_name, block_name, function))
            layers_by_block[block_name] = tuple(layers)
        return layers_by_block

    def _validate_block_stacks(self) -> None:
        for _block_name, layers in self.block_layers.items():
            seen_functions: set[int] = set()
            for layer in layers:
                function_id = id(layer.function)
                if function_id in seen_functions:
                    repeated_sources = tuple(
                        layer.source
                        for layer in layers
                        if id(layer.function) == function_id
                    )
                    raise CompositionCycleError(repeated_sources)
                seen_functions.add(function_id)

    def block_sources(self, block_name: str) -> tuple[str, ...]:
        """Return contributing source names for a block in priority order."""
        return tuple(layer.source for layer in self.block_layers.get(block_name, ()))

    def _new_context(
        self, args: tuple[t.Any, ...], kwargs: dict[str, t.Any]
    ) -> Context:
        context = self.root.new_context(dict(*args, **kwargs))
        for block_name, layers in self.block_layers.items():
            context.blocks[block_name] = [layer.function for layer in layers]
        return context

    def render(self, *args: t.Any, **kwargs: t.Any) -> str:
        """Render the composed root template with the given context."""
        if self.environment.is_async:
            return asyncio.run(self.render_async(*args, **kwargs))

        context = self._new_context(args, kwargs)
        try:
            return self.environment.concat(self.root.root_render_func(context))
        except Exception:
            self.environment.handle_exception()

    async def render_async(self, *args: t.Any, **kwargs: t.Any) -> str:
        """Render the composition in an async-enabled environment."""
        context = self._new_context(args, kwargs)
        root_render = t.cast(
            t.Callable[[Context], t.AsyncIterator[str]],
            self.root.root_render_func,
        )
        try:
            return self.environment.concat(
                [piece async for piece in root_render(context)]
            )
        except Exception:
            self.environment.handle_exception()

    def __repr__(self) -> str:
        return f"<SegmentComposition priority={self.priority!r}>"


SegmentComposer = SegmentComposition
MultiSourceSegmentComposer = SegmentComposition


def compose_segments(
    environment: Environment,
    sources: SourceCollection,
    priority: t.Sequence[str] | None = None,
) -> SegmentComposition:
    """Create a SegmentComposition from explicit sources."""
    return SegmentComposition(environment, sources, priority)


def _compile_segment_template(
    environment: Environment,
    source: InlineSource,
    source_name: str,
) -> Template:
    if isinstance(source, Template):
        if source.environment is not environment:
            raise CompositionConfigurationError(
                f"Segment source {source_name!r} uses a Template created by "
                "another Environment."
            )
        return source

    if not isinstance(source, (str, TemplateNode)):
        raise CompositionConfigurationError(
            f"Unsupported segment template for {source_name!r}: {type(source)!r}."
        )

    compiled = environment.compile(
        source,
        name=f"jinja2-composition:{source_name}",
        filename=f"jinja2-composition/{source_name}",
    )
    if isinstance(compiled, str):
        raise CompositionConfigurationError(
            f"Internal error while compiling segment source {source_name!r}."
        )
    code = t.cast(CodeType, compiled)
    return Template.from_code(environment, code, environment.make_globals(None), None)


def _find_dependency_cycle(
    graph: Mapping[str, tuple[str, ...]],
) -> list[str] | None:
    state = {name: 0 for name in graph}
    path: list[str] = []

    def visit(name: str) -> list[str] | None:
        state[name] = 1
        path.append(name)

        for dependency in graph[name]:
            dependency_state = state[dependency]
            if dependency_state == 1:
                cycle_start = path.index(dependency)
                return path[cycle_start:]
            if dependency_state == 0:
                cycle = visit(dependency)
                if cycle is not None:
                    return cycle

        path.pop()
        state[name] = 2
        return None

    for name in graph:
        if state[name] == 0:
            cycle = visit(name)
            if cycle is not None:
                return cycle
    return None
