"""Explicitly marked, recomputable template fragments.

Repeatedly rendering the same notification template often changes only a
handful of form values.  This module adds an opt-in (but always available)
marker for regions that can be recomputed independently:

.. code-block:: jinja

    {% for item in items %}
      {% fragment name="notice-row" key=item.id %}
        ...
      {% endfragment %}
    {% endfor %}

A FragmentTracker drives a first capture render.  While the marked regions
execute it records the real dependencies (context names, attribute/item
accesses, loop positions and the names used by dynamic includes, including
variables reached through macros) together with the rendered result of
every fragment.  A later FragmentTracker.refresh runs the template again
but reuses the stored content of fragments whose captured dependencies are
unchanged.  Only changed fragments are rendered again and returned, in
document/update order, as FragmentUpdate objects.

Without an active tracker the marker is transparent: the block body is
rendered exactly as an ordinary block and Template.render /
Template.generate behaviour is unchanged.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import inspect
import json
import typing as t
from dataclasses import dataclass
from dataclasses import field

from . import nodes
from .ext import Extension
from .runtime import Undefined
from .utils import missing

if t.TYPE_CHECKING:
    from .environment import Environment
    from .environment import Template

__all__ = [
    "Dependency",
    "FragmentExtension",
    "FragmentId",
    "FragmentRecord",
    "FragmentSession",
    "FragmentSnapshot",
    "FragmentTracker",
    "FragmentUpdate",
    "FragmentUpdateList",
    "capture_fragments",
    "refresh_fragments",
]

#: Context variable holding the recording of the render currently in
#: progress.  None means no fragment tracking for this render.
_ACTIVE_RECORDING: contextvars.ContextVar[_Recording | None] = contextvars.ContextVar(
    "jinja2_fragment_recording", default=None
)

_NAME_ALIASES = (
    "name",
    "block",
    "block_name",
    "blockname",
    "tag",
    "fragment_name",
    "label",
)
_KEY_ALIASES = (
    "key",
    "id",
    "identity",
    "stable_key",
    "stablekey",
    "pk",
    "for_key",
)


class FragmentId(t.NamedTuple):
    """Stable identity of a marked fragment.

    name is the caller chosen block name (shared by the iterations of a
    loop) and key is the caller supplied stable identity inside that name
    (for example the row id).
    """

    name: str
    key: t.Any


def normalize_key(key: t.Any) -> t.Any:
    """Return a hashable, equality stable representation of a key."""
    if key is None or isinstance(key, (str, bool, int, float)):
        return key
    if isinstance(key, tuple):
        try:
            return tuple(normalize_key(item) for item in key)
        except Exception:  # pragma: no cover - defensive
            return repr(key)
    try:
        return json.dumps(key, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        return repr(key)


def coerce_name(name: t.Any) -> str:
    if isinstance(name, str) and name:
        return name
    if name is None:
        return "fragment"
    return str(name)


@dataclass
class Dependency:
    """A single observed value dependency of a fragment.

    path is a symbolic path from a render context root to the accessed
    value.  Segments are (kind, argument) pairs where kind is one of name,
    index, attr or item.  value is the value observed during capture.
    owner is set for accesses on objects that could not be rooted in the
    context (used for in-place mutation checks).
    """

    kind: str
    path: tuple[tuple[str, t.Any], ...]
    value: t.Any = None
    access: str | None = None
    arg: t.Any = None
    owner: t.Any = None


@dataclass
class FragmentRecord:
    """Captured result and dependencies of one FragmentId."""

    identity: FragmentId
    content: str
    dependencies: list[Dependency] = field(default_factory=list)
    order: int = 0
    lineno: int | None = None
    raw_key: t.Any = None

    @property
    def name(self) -> str:
        return self.identity.name

    @property
    def key(self) -> t.Any:
        return self.raw_key if self.raw_key is not None else self.identity.key


@dataclass
class FragmentUpdate:
    """A fragment whose content must be replaced after a context change."""

    identity: FragmentId
    content: str
    order: int
    dependencies: tuple[Dependency, ...] = field(default_factory=tuple)
    reason: str = "changed"
    lineno: int | None = None
    raw_key: t.Any = None

    @property
    def name(self) -> str:
        return self.identity.name

    @property
    def key(self) -> t.Any:
        return self.raw_key if self.raw_key is not None else self.identity.key


class FragmentUpdateList(list[FragmentUpdate]):
    """Ordered updates returned by FragmentTracker.refresh.

    The list itself contains the FragmentUpdate objects in update
    (document) order.  Additional metadata is available as attributes.
    """

    #: Full rendered output of the refresh pass (cached fragments included).
    output: str | None = None
    #: Identities of the updated fragments in update order.
    order: list[FragmentId] = []
    #: Every fragment identity encountered during the refresh, document order.
    document_order: list[FragmentId] = []
    #: Previously known identities that no longer appear in the template.
    removed: list[FragmentId] = []

    @property
    def updates(self) -> FragmentUpdateList:
        return self

    def ids(self) -> list[FragmentId]:
        return [update.identity for update in self]


@dataclass
class FragmentSnapshot:
    """View of the latest captured fragment state."""

    records: dict[FragmentId, FragmentRecord]
    order: list[FragmentId]
    output: str | None = None

    def get(self, name: str, key: t.Any = None) -> FragmentRecord | None:
        return self.records.get(FragmentId(coerce_name(name), normalize_key(key)))

    def __len__(self) -> int:
        return len(self.records)


class _PathTracker:
    """Maps live object ids to symbolic context paths during one render."""

    def __init__(self) -> None:
        self.paths: dict[int, tuple[tuple[str, t.Any], ...]] = {}
        self._keep_alive: list[t.Any] = []

    def register(self, obj: t.Any, path: tuple[tuple[str, t.Any], ...]) -> None:
        if obj is None or isinstance(obj, (str, bytes, bool, int, float)):
            return
        try:
            obj_id = id(obj)
        except Exception:  # pragma: no cover - defensive
            return
        self.paths[obj_id] = path
        # Keep the object alive so its id cannot be reused during the render.
        self._keep_alive.append(obj)

    def path_of(self, obj: t.Any) -> tuple[tuple[str, t.Any], ...] | None:
        if obj is None or isinstance(obj, (str, bytes, bool, int, float)):
            return None
        return self.paths.get(id(obj))

    def note_loop_item(self, loop_context: t.Any, item: t.Any) -> None:
        parent = self.path_of(getattr(loop_context, "_iterable", None))
        if parent is None:
            return
        index = getattr(loop_context, "index0", 0)
        self.register(item, parent + (("index", index),))

    def wrap_root(self, name: str, value: t.Any) -> t.Any:
        return self.note_value(value, (("name", name),))

    def note_value(self, value: t.Any, path: tuple[tuple[str, t.Any], ...]) -> t.Any:
        # Register value at path and wrap sequences so plain for-loops
        # (which do not go through LoopContext unless loop is used) report
        # the index path of every iterated element.
        if isinstance(value, list):
            wrapped: t.Any = _TrackedList(value, self, path)
            self.paths[id(wrapped)] = path
            self._keep_alive.append(wrapped)
            return wrapped
        if isinstance(value, tuple):
            wrapped = _TrackedTuple(value, self, path)
            self.paths[id(wrapped)] = path
            self._keep_alive.append(wrapped)
            return wrapped
        self.register(value, path)
        return value


class _TrackedList(list):
    """List wrapper that records index paths while being iterated."""

    def __init__(
        self,
        items: t.Iterable[t.Any],
        tracker: _PathTracker,
        path: tuple[tuple[str, t.Any], ...],
    ) -> None:
        super().__init__(items)
        self._fragment_tracker = tracker
        self._fragment_path = path

    def __iter__(self) -> t.Iterator[t.Any]:
        for index, item in enumerate(list.__iter__(self)):
            self._fragment_tracker.register(
                item, self._fragment_path + (("index", index),)
            )
            yield item


class _TrackedTuple(tuple):
    """Tuple wrapper that records index paths while being iterated."""

    def __new__(
        cls,
        items: t.Iterable[t.Any],
        tracker: _PathTracker,
        path: tuple[tuple[str, t.Any], ...],
    ) -> _TrackedTuple:
        obj = super().__new__(cls, items)
        obj._fragment_tracker = tracker
        obj._fragment_path = path
        return obj

    def __iter__(self) -> t.Iterator[t.Any]:
        for index, item in enumerate(tuple.__iter__(self)):
            self._fragment_tracker.register(
                item, self._fragment_path + (("index", index),)
            )
            yield item


class _FragmentTrace:
    __slots__ = ("identity", "raw_key", "lineno", "dependencies", "recompute", "reason")

    def __init__(
        self, identity: FragmentId, raw_key: t.Any, lineno: int | None
    ) -> None:
        self.identity = identity
        self.raw_key = raw_key
        self.lineno = lineno
        self.dependencies: list[Dependency] = []
        self.recompute = True
        self.reason = "captured"


class _Recording:
    """State of one tracked capture/refresh render."""

    def __init__(self, mode: str, tracker: FragmentTracker) -> None:
        self.mode = mode
        self.tracker = tracker
        self.path_tracker = _PathTracker()
        self.stack: list[_FragmentTrace] = []
        self.records: dict[FragmentId, FragmentRecord] = {}
        self.emission_order: list[FragmentId] = []
        self.updates: list[FragmentUpdate] = []
        self.root_context: t.Any = None
        self.suppressed = 0

    @contextlib.contextmanager
    def muted(self) -> t.Iterator[None]:
        self.suppressed += 1
        try:
            yield
        finally:
            self.suppressed -= 1

    @property
    def current(self) -> _FragmentTrace | None:
        return self.stack[-1] if self.stack else None

    def begin(self, name: t.Any, key: t.Any, lineno: int | None) -> _FragmentTrace:
        identity = FragmentId(coerce_name(name), normalize_key(key))
        trace = _FragmentTrace(identity, key, lineno)
        self.emission_order.append(identity)

        if self.mode == "capture":
            trace.recompute = True
            trace.reason = "captured"
        else:
            existing = self.tracker.records.get(identity)
            if existing is None:
                trace.recompute = True
                trace.reason = "new"
            else:
                with self.muted():
                    dirty = _record_is_dirty(
                        existing, self.root_context, self.tracker.environment
                    )
                trace.recompute = dirty
                trace.reason = "changed" if dirty else "unchanged"

        self.stack.append(trace)
        return trace

    def discard(self, trace: _FragmentTrace) -> None:
        with contextlib.suppress(ValueError):
            self.stack.remove(trace)

    def skip(self, trace: _FragmentTrace) -> None:
        self.discard(trace)

    def commit(self, trace: _FragmentTrace, rendered: t.Any) -> FragmentRecord:
        self.discard(trace)
        dependencies = _deduplicate(trace.dependencies)
        try:
            order = self.emission_order.index(trace.identity) + 1
        except ValueError:
            order = len(self.records) + 1

        record = FragmentRecord(
            identity=trace.identity,
            content=str(rendered),
            dependencies=dependencies,
            order=order,
            lineno=trace.lineno,
            raw_key=trace.raw_key,
        )
        self.records[trace.identity] = record

        if self.mode == "refresh" and trace.recompute:
            self.updates.append(
                FragmentUpdate(
                    identity=trace.identity,
                    content=record.content,
                    order=len(self.updates) + 1,
                    dependencies=tuple(dependencies),
                    reason=trace.reason,
                    lineno=trace.lineno,
                    raw_key=trace.raw_key,
                )
            )
        return record


def _deduplicate(dependencies: list[Dependency]) -> list[Dependency]:
    seen: set[t.Any] = set()
    result: list[Dependency] = []
    for dependency in dependencies:
        try:
            marker: t.Any = dependency.path
            hash(marker)
        except TypeError:
            result.append(dependency)
            continue
        if marker in seen:
            continue
        seen.add(marker)
        result.append(dependency)
    return result


def _same_value(old: t.Any, new: t.Any) -> bool:
    if old is missing or new is missing:
        return old is new or repr(old) == repr(new)
    if isinstance(old, Undefined) or isinstance(new, Undefined):
        return type(old) is type(new) and str(old) == str(new)
    try:
        equality = old == new
    except Exception:
        return False
    if equality is NotImplemented:
        return old is new
    return bool(equality)


def _resolve_path(environment: Environment, context: t.Any, path: tuple) -> t.Any:
    current: t.Any = None
    for kind, argument in path:
        if kind == "name":
            current = context.resolve_or_missing(argument)
        elif kind == "index":
            current = environment.getitem(current, argument)
        elif kind == "attr":
            current = environment.getattr(current, argument)
        elif kind == "item":
            current = environment.getitem(current, argument)
        else:  # pragma: no cover - identity segments handled separately
            raise KeyError(kind)
        if current is missing or isinstance(current, Undefined):
            return current
    return current


def _record_is_dirty(
    record: FragmentRecord, context: t.Any, environment: Environment | None
) -> bool:
    if environment is None or context is None:
        # Without a replay environment we cannot prove the fragment unchanged.
        return True
    for dependency in record.dependencies:
        try:
            if dependency.owner is not None:
                if dependency.access == "getattr":
                    current = environment.getattr(dependency.owner, dependency.arg)
                else:
                    current = environment.getitem(dependency.owner, dependency.arg)
            else:
                current = _resolve_path(environment, context, dependency.path)
        except Exception:
            return True
        if not _same_value(dependency.value, current):
            return True
    return False


def _record_name(recording: _Recording, key: str, value: t.Any) -> None:
    value = recording.path_tracker.wrap_root(key, value)
    trace = recording.current
    if trace is not None:
        trace.dependencies.append(
            Dependency(kind="name", path=(("name", key),), value=value)
        )
    return value


def _record_access(
    recording: _Recording,
    access: str,
    argument: t.Any,
    owner: t.Any,
    value: t.Any,
) -> None:
    path_tracker = recording.path_tracker
    owner_path = path_tracker.path_of(owner)
    segment_kind = "attr" if access == "getattr" else "item"
    segment = (segment_kind, argument)

    if owner_path is not None:
        path = owner_path + (segment,)
        owner_ref = None
    else:
        # The owner is not reachable from a context root (for example a value
        # produced by a call).  Keep a strong reference so in-place mutation
        # of the same object can still be observed.
        path = (("object", id(owner)), segment)
        owner_ref = owner

    wrapped = path_tracker.note_value(value, path)
    trace = recording.current
    if trace is not None:
        trace.dependencies.append(
            Dependency(
                kind="access",
                path=path,
                value=wrapped,
                access=access,
                arg=argument,
                owner=owner_ref,
            )
        )
    return wrapped


def _make_tracking_loop(base_cls: type, asynchronous: bool) -> type:
    if asynchronous:

        async def __anext__(self: t.Any) -> tuple[t.Any, t.Any]:
            item, loop = await base_cls.__anext__(self)
            recording = _ACTIVE_RECORDING.get()
            if recording is not None:
                recording.path_tracker.note_loop_item(self, item)
            return item, loop

        return type(
            f"_Tracking{base_cls.__name__}",
            (base_cls,),
            {"__anext__": __anext__},
        )

    def __next__(self: t.Any) -> tuple[t.Any, t.Any]:
        item, loop = base_cls.__next__(self)
        recording = _ACTIVE_RECORDING.get()
        if recording is not None:
            recording.path_tracker.note_loop_item(self, item)
        return item, loop

    return type(
        f"_Tracking{base_cls.__name__}",
        (base_cls,),
        {"__next__": __next__},
    )


@contextlib.contextmanager
def _instrument(template: Template) -> t.Iterator[None]:
    """Install dependency capture hooks for one tracked render."""
    environment = template.environment
    env_dict = environment.__dict__

    had_context_class = "context_class" in env_dict
    original_context_class = environment.context_class

    class TrackingContext(original_context_class):  # type: ignore[misc, valid-type]
        def __init__(self, *args: t.Any, **kwargs: t.Any) -> None:
            super().__init__(*args, **kwargs)
            recording = _ACTIVE_RECORDING.get()
            if recording is not None and recording.root_context is None:
                recording.root_context = self

        def resolve_or_missing(self, key: str) -> t.Any:
            value = super().resolve_or_missing(key)
            recording = _ACTIVE_RECORDING.get()
            if recording is not None and recording.suppressed == 0:
                return _record_name(recording, key, value)
            return value

    environment.context_class = TrackingContext  # type: ignore[assignment]

    had_getattr = "getattr" in env_dict
    had_getitem = "getitem" in env_dict
    original_getattr = environment.getattr
    original_getitem = environment.getitem

    def tracking_getattr(obj: t.Any, attribute: str) -> t.Any:
        value = original_getattr(obj, attribute)
        recording = _ACTIVE_RECORDING.get()
        if recording is not None and recording.suppressed == 0:
            return _record_access(recording, "getattr", attribute, obj, value)
        return value

    def tracking_getitem(obj: t.Any, argument: t.Any) -> t.Any:
        value = original_getitem(obj, argument)
        recording = _ACTIVE_RECORDING.get()
        if recording is not None and recording.suppressed == 0:
            return _record_access(recording, "getitem", argument, obj, value)
        return value

    environment.getattr = tracking_getattr  # type: ignore[assignment]
    environment.getitem = tracking_getitem  # type: ignore[assignment]

    globals_dict = getattr(template.root_render_func, "__globals__", None)
    saved_loop_classes: dict[str, type] = {}
    if isinstance(globals_dict, dict):
        for global_name, asynchronous in (
            ("LoopContext", False),
            ("AsyncLoopContext", True),
        ):
            base_cls = globals_dict.get(global_name)
            if isinstance(base_cls, type):
                saved_loop_classes[global_name] = base_cls
                globals_dict[global_name] = _make_tracking_loop(base_cls, asynchronous)

    try:
        yield
    finally:
        if had_context_class:
            environment.context_class = original_context_class  # type: ignore[assignment]
        else:
            del environment.context_class

        if had_getattr:
            environment.getattr = original_getattr  # type: ignore[assignment]
        else:
            del environment.getattr

        if had_getitem:
            environment.getitem = original_getitem  # type: ignore[assignment]
        else:
            del environment.getitem

        if isinstance(globals_dict, dict):
            for global_name, base_cls in saved_loop_classes.items():
                globals_dict[global_name] = base_cls


def _extract_header(
    args: t.Sequence[t.Any], kwargs: dict[str, t.Any]
) -> tuple[t.Any, t.Any]:
    name: t.Any = None
    key: t.Any = None
    for alias in _NAME_ALIASES:
        if alias in kwargs:
            name = kwargs.pop(alias)
            break
    for alias in _KEY_ALIASES:
        if alias in kwargs:
            key = kwargs.pop(alias)
            break
    if args:
        if name is None:
            name = args[0]
        if len(args) > 1 and key is None:
            key = args[1]
    return name, key


class FragmentExtension(Extension):
    """Adds the fragment and recompute block tags.

    The tag accepts name/block (the shared block name) and key/id (the
    caller supplied stable identity).  The positional form
    fragment "name", key is supported as well.
    """

    tags: set[str] = {"fragment", "recompute"}

    def parse(self, parser: t.Any) -> nodes.Node:
        lineno = parser.stream.current.lineno
        tag_name = next(parser.stream).value

        args: list[nodes.Expr] = []
        kwargs: list[nodes.Keyword] = []

        while True:
            current = parser.stream.current
            if current.type in ("block_end", "eof"):
                break
            if current.type == "name" and parser.stream.look().type == "assign":
                keyword_name = current.value
                parser.stream.skip(2)
                value = parser.parse_expression()
                kwargs.append(nodes.Keyword(keyword_name, value, lineno=value.lineno))
            else:
                args.append(parser.parse_expression())

            if parser.stream.current.type == "comma":
                next(parser.stream)
            # Tag header arguments are whitespace separated; an optional
            # comma may be used between them as well.
            continue

        body = parser.parse_statements((f"name:end{tag_name}",), drop_needle=True)
        method_name = (
            "_fragment_dispatch_async"
            if self.environment.is_async
            else "_fragment_dispatch"
        )
        call = self.call_method(method_name, args, kwargs, lineno=lineno)
        return nodes.CallBlock(call, [], [], body).set_lineno(lineno)

    def _fragment_dispatch(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        caller = kwargs.pop("caller", None)
        name, key = _extract_header(args, kwargs)
        recording = _ACTIVE_RECORDING.get()

        if recording is None or caller is None:
            return caller() if caller is not None else ""

        trace = recording.begin(name, key, None)
        if not trace.recompute:
            recording.skip(trace)
            return recording.tracker.records[trace.identity].content

        try:
            rendered = caller()
        except BaseException:
            recording.discard(trace)
            raise
        recording.commit(trace, rendered)
        return rendered

    async def _fragment_dispatch_async(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        caller = kwargs.pop("caller", None)
        name, key = _extract_header(args, kwargs)
        recording = _ACTIVE_RECORDING.get()

        if recording is None or caller is None:
            if caller is None:
                return ""
            rendered = caller()
            if inspect.isawaitable(rendered):
                rendered = await rendered
            return rendered

        trace = recording.begin(name, key, None)
        if not trace.recompute:
            recording.skip(trace)
            return recording.tracker.records[trace.identity].content

        try:
            rendered = caller()
            if inspect.isawaitable(rendered):
                rendered = await rendered
        except BaseException:
            recording.discard(trace)
            raise
        recording.commit(trace, rendered)
        return rendered


class FragmentTracker:
    """Capture fragment dependencies/results and compute ordered updates.

    Typical usage::

        tracker = FragmentTracker()
        first_html = tracker.capture(template, context)
        # ... mutate the form data ...
        updates = tracker.refresh(new_context)
        for update in updates:
            apply(update.order, update.content)
    """

    def __init__(
        self,
        template: Template | None = None,
        environment: Environment | None = None,
    ) -> None:
        self._template = template
        self.environment = environment or (
            template.environment if template is not None else None
        )
        self.records: dict[FragmentId, FragmentRecord] = {}
        self.order: list[FragmentId] = []
        self.updates: FragmentUpdateList | None = None
        self.last_output: str | None = None
        self.capture_count = 0

    @property
    def template(self) -> Template | None:
        return self._template

    def bind(self, template: Template) -> FragmentTracker:
        self._template = template
        self.environment = template.environment
        return self

    def reset(self) -> None:
        self.records.clear()
        self.order.clear()
        self.updates = None
        self.last_output = None
        self.capture_count = 0

    def get(self, name: str, key: t.Any = None) -> FragmentRecord | None:
        return self.records.get(FragmentId(coerce_name(name), normalize_key(key)))

    def snapshot(self) -> FragmentSnapshot:
        return FragmentSnapshot(
            records=dict(self.records),
            order=list(self.order),
            output=self.last_output,
        )

    def _resolve(
        self,
        template: Template | t.Mapping[str, t.Any] | None,
        context: t.Mapping[str, t.Any] | None,
        kwargs: dict[str, t.Any],
    ) -> tuple[Template, dict[str, t.Any]]:
        if hasattr(template, "root_render_func"):
            resolved_template = t.cast("Template", template)
            resolved_context = context
        else:
            if self._template is None:
                raise RuntimeError(
                    "FragmentTracker has no template; pass a template to "
                    "capture() or bind() one first."
                )
            resolved_template = self._template
            resolved_context = template if template is not None else context

        if self.environment is None:
            self.environment = resolved_template.environment

        variables: dict[str, t.Any] = dict(resolved_context or {})
        variables.update(kwargs)
        return resolved_template, variables

    def capture(
        self,
        template: Template | t.Mapping[str, t.Any] | None = None,
        context: t.Mapping[str, t.Any] | None = None,
        **kwargs: t.Any,
    ) -> str:
        """Render once and capture every marked fragment.

        Returns the full rendered output.  Later refresh calls compare
        against this capture and the latest refresh state.
        """
        resolved_template, variables = self._resolve(template, context, kwargs)
        recording = _Recording("capture", self)
        token = _ACTIVE_RECORDING.set(recording)
        try:
            with _instrument(resolved_template):
                ctx = resolved_template.new_context(variables)
                recording.root_context = ctx
                try:
                    output = _concat_render(resolved_template, ctx)
                except Exception:
                    resolved_template.environment.handle_exception()
                    raise

            self.records = dict(recording.records)
            self.order = list(recording.emission_order)
            self.last_output = output
            self._template = resolved_template
            self.environment = resolved_template.environment
            self.capture_count += 1
            return output
        finally:
            _ACTIVE_RECORDING.reset(token)

    #: Alias for capture for a render-and-track style API.
    def render(
        self,
        template: Template | t.Mapping[str, t.Any] | None = None,
        context: t.Mapping[str, t.Any] | None = None,
        **kwargs: t.Any,
    ) -> str:
        return self.capture(template, context, **kwargs)

    def refresh(
        self,
        context: t.Mapping[str, t.Any] | None = None,
        **kwargs: t.Any,
    ) -> FragmentUpdateList:
        """Re-render with context and return the ordered fragment updates.

        Unchanged fragments reuse their captured content and are not
        executed again.  Changed/new fragments are recomputed; the returned
        list is ordered by document emission order.  The full refreshed
        output is available as result.output and tracker.last_output.
        """
        if self._template is None:
            raise RuntimeError(
                "FragmentTracker.refresh() requires a template; call "
                "capture(template, context) with a template first."
            )
        if not self.records:
            raise RuntimeError(
                "FragmentTracker.refresh() requires an initial capture(); "
                "call capture(template, context) first."
            )

        variables: dict[str, t.Any] = dict(context or {})
        variables.update(kwargs)
        previous_order = list(self.order)
        recording = _Recording("refresh", self)
        token = _ACTIVE_RECORDING.set(recording)
        try:
            with _instrument(self._template):
                ctx = self._template.new_context(variables)
                recording.root_context = ctx
                try:
                    output = _concat_render(self._template, ctx)
                except Exception:
                    self._template.environment.handle_exception()
                    raise

            for identity, record in recording.records.items():
                self.records[identity] = record

            encountered = set(recording.emission_order)
            removed = [
                identity for identity in previous_order if identity not in encountered
            ]
            if recording.emission_order:
                self.order = list(recording.emission_order)

            updates = FragmentUpdateList(recording.updates)
            updates.output = output
            updates.order = [update.identity for update in recording.updates]
            updates.document_order = list(recording.emission_order)
            updates.removed = removed

            self.updates = updates
            self.last_output = output
            return updates
        finally:
            _ACTIVE_RECORDING.reset(token)

    #: Common alternative names for the recompute entry point.
    update = refresh
    recompute = refresh
    diff = refresh
    rerender = refresh
    plan = refresh


#: Convenience alias emphasizing the session/registry style of usage.
FragmentSession = FragmentTracker


def capture_fragments(
    template: Template,
    context: t.Mapping[str, t.Any] | None = None,
    *,
    tracker: FragmentTracker | None = None,
    **kwargs: t.Any,
) -> tuple[str, FragmentTracker]:
    """Capture a template with a fresh or supplied FragmentTracker."""
    fragment_tracker = tracker or FragmentTracker()
    output = fragment_tracker.capture(template, context, **kwargs)
    return output, fragment_tracker


def refresh_fragments(
    tracker: FragmentTracker,
    context: t.Mapping[str, t.Any] | None = None,
    **kwargs: t.Any,
) -> FragmentUpdateList:
    """Functional wrapper around FragmentTracker.refresh."""
    return tracker.refresh(context, **kwargs)


def _concat_render(template: Template, context: t.Any) -> str:
    """Consume a template root render function for sync or async envs."""
    environment = template.environment
    root_render = template.root_render_func(context)
    if environment.is_async:

        async def _collect_async() -> str:
            return environment.concat([chunk async for chunk in root_render])

        return asyncio.run(_collect_async())
    return environment.concat(root_render)
