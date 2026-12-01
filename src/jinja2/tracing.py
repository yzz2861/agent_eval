"""Call-level optional tracing of template value accesses.

This module provides the side-channel tracing machinery used by the
compiled template code.  Tracing is opt-in per render call::

    from jinja2 import Environment
    from jinja2.tracing import TraceCollector

    env = Environment(loader=...)
    collector = TraceCollector()
    output = env.get_template("email.html").render(
        email={"to": "a@example.com"}, tracer=collector
    )

    for event in collector.events:
        print(event.template, event.lineno, event.path, event.status)

Trace events never appear in the rendered output: the compiled code calls
the helpers in this module around the ordinary runtime lookups and the
helpers return the exact value the lookup would have returned.  When no
tracer is active the helpers are a cheap passthrough.

The trace follows every access site the compiler emits, including accesses
inside macros (using the macro's defining template), included templates,
loop variables and the arguments of the built-in ``default`` filter.
Boolean ``and``/``or`` short-circuiting is handled by the normal Python
evaluation order: an operand that is never evaluated simply produces no
event.
"""

from __future__ import annotations

import contextvars
import dataclasses
import typing as t
from contextlib import contextmanager

from .utils import internalcode
from .utils import is_undefined
from .utils import missing

if t.TYPE_CHECKING:
    from .runtime import Context

_UNSET: t.Any = object()

# The tracer of the render call currently executing.  This context var is
# authoritative for the current call: every render entry point sets it to
# the per-call tracer (or None for an untraced call).  Preferring it over
# a tracer attached to a long-lived cached context (such as the context of
# a cached imported module whose macros close over it) keeps call-level
# tracing isolated between render calls.  It also reaches filters like
# the built-in default filter that do not receive the context.
_active_tracer: contextvars.ContextVar[t.Any] = contextvars.ContextVar(
    "jinja2_active_tracer", default=_UNSET
)


@dataclasses.dataclass
class TraceLink:
    """Location information attached to an :class:`~jinja2.Undefined`
    value so a later filter (``default``) can report the access that
    produced it.
    """

    template: str | None
    lineno: int
    path: str | None
    seq: int
    kind: str


@dataclasses.dataclass
class TraceEvent:
    """One observed value access or tracing-relevant runtime decision.

    Attributes:
        seq: Order of the event within the collecting trace (assigned by
            :class:`TraceCollector`).
        kind: ``"name"`` for a variable load, ``"attr"`` for
            ``obj.attr``, ``"item"`` for ``obj[key]`` and ``"default"``
            for a decision of the built-in ``default`` filter.
        path: Best-effort source-level field path, for example
            ``email.fill_code`` or ``items[0].name``.
        template: Name of the template where the access site is defined.
            For macros this is the template that defines the macro, even
            when the macro is called from another template.
        lineno: Line number of the access site in ``template``.
        status: ``"ok"``, ``"undefined"``, ``"missing"`` or
            ``"error"`` for access events; ``"applied"`` or
            ``"passed"`` for ``default`` events.
        segment: The attribute name, item key or variable name.
        value_type: Type name of the resolved value.
        value_repr: Truncated ``repr`` of the resolved value.
        detail: Human readable detail (undefined message, error, ...).
        parent_seq: Sequence of the access event a ``default`` decision
            is linked to.
    """

    kind: str
    path: str | None = None
    template: str | None = None
    lineno: int = 0
    status: str = "ok"
    seq: int = 0
    segment: str | None = None
    value_type: str | None = None
    value_repr: str | None = None
    detail: str | None = None
    parent_seq: int | None = None


class Tracer(t.Protocol):
    """Protocol implemented by trace sinks.  A tracer may also be a
    plain callable accepting a :class:`TraceEvent`.
    """

    def record(self, event: TraceEvent) -> None: ...


class NullTracer:
    """Tracer that discards every event."""

    def record(self, event: TraceEvent) -> None:
        pass


null_tracer = NullTracer()


class TraceCollector:
    """Collects :class:`TraceEvent` objects for one or more render calls.

    Pass an instance as ``tracer=`` to :meth:`Template.render` (or
    ``generate``/``stream``/``render_async``).  The collector is also
    itself callable, so it can be used as a plain tracer function.
    """

    def __init__(self, *, max_repr: int = 100) -> None:
        self.events: list[TraceEvent] = []
        self.max_repr = max_repr
        self._seq = 0

    def record(self, event: TraceEvent) -> None:
        self._seq += 1
        event.seq = self._seq
        self.events.append(event)

    def __call__(self, event: TraceEvent) -> None:
        self.record(event)

    def reset(self) -> None:
        """Remove all collected events and restart sequence numbering."""
        self.events.clear()
        self._seq = 0

    def paths(self, kind: str | None = None) -> list[str]:
        """Return the distinct field paths observed, in first-seen order."""
        result: list[str] = []
        for event in self.events:
            if event.path is None:
                continue
            if kind is not None and event.kind != kind:
                continue
            if event.path not in result:
                result.append(event.path)
        return result

    def for_template(self, template: str) -> list[TraceEvent]:
        """Return the events recorded for one template name."""
        return [event for event in self.events if event.template == template]

    def format_report(self) -> str:
        """Return a human readable, line-oriented trace report."""
        lines = [f"Jinja access trace ({len(self.events)} events)"]
        for event in self.events:
            if event.template and event.lineno:
                location = f"{event.template}:{event.lineno}"
            elif event.template:
                location = event.template
            else:
                location = "filter"
            extra = event.detail or event.value_repr or ""
            lines.append(
                f"#{event.seq:<3} {event.kind:<7} {location:<34}"
                f" {event.path or '-':<34} {event.status:<9} {extra}"
            )
        return "\n".join(lines)


def _safe_repr(value: t.Any, limit: int = 100) -> str:
    try:
        rendered = repr(value)
    except Exception as exc:  # pragma: no cover - defensive
        return f"<repr failed: {type(exc).__name__}>"
    if len(rendered) > limit:
        return rendered[: limit - 3] + "..."
    return rendered


def _template_name(context: t.Any) -> str | None:
    return getattr(context, "name", None)


def _resolve_tracer(context: t.Any | None) -> t.Any:
    current = _active_tracer.get(_UNSET)
    if current is not _UNSET:
        # A render scope is active (possibly with tracer=None for an
        # untraced call); it wins over any tracer pinned on a cached
        # context.
        return current
    # No render scope (for example a context driven directly); fall back
    # to the tracer attached to the context.
    return getattr(context, "tracer", None) if context is not None else None


def _dispatch(tracer: t.Any, event: TraceEvent) -> None:
    record = getattr(tracer, "record", None)
    if callable(record):
        record(event)
    elif callable(tracer):
        tracer(event)


def _emit(tracer: t.Any, event: TraceEvent) -> None:
    _dispatch(tracer, event)


def _emit_safe(tracer: t.Any, event: TraceEvent) -> None:
    # Tracing must never mask or replace an exception raised by the
    # template runtime (in particular the original StrictUndefined error).
    try:
        _dispatch(tracer, event)
    except Exception:
        pass


@contextmanager
def tracer_scope(tracer: t.Any) -> t.Iterator[None]:
    """Activate ``tracer`` for the duration of a render call.

    The context variable is reset even when rendering raises, so tracing
    state never leaks between calls.
    """
    token = _active_tracer.set(tracer)
    try:
        yield
    finally:
        _active_tracer.reset(token)


def _describe(value: t.Any) -> tuple[str, str, str | None, str | None]:
    if is_undefined(value):
        message = None
        try:
            message = value._undefined_message
        except Exception:  # pragma: no cover - defensive
            message = None
        return (
            "undefined",
            type(value).__name__,
            _safe_repr(value),
            message,
        )
    if value is missing:
        return "missing", "missing", "missing", None
    return "ok", type(value).__name__, _safe_repr(value), None


def _link_undefined(value: t.Any, event: TraceEvent) -> None:
    if not is_undefined(value):
        return
    link = TraceLink(
        template=event.template,
        lineno=event.lineno,
        path=event.path,
        seq=event.seq,
        kind=event.kind,
    )
    try:
        value._jinja_trace_link = link
    except (AttributeError, TypeError):
        # Custom undefined implementations without the tracing slot are
        # still traced for the access event itself.
        pass


def _record_access(
    tracer: t.Any,
    kind: str,
    path: str | None,
    segment: str | None,
    context: Context,
    lineno: int,
    value: t.Any,
) -> None:
    status, value_type, value_repr, detail = _describe(value)
    event = TraceEvent(
        kind=kind,
        path=path,
        template=_template_name(context),
        lineno=lineno,
        status=status,
        segment=segment,
        value_type=value_type,
        value_repr=value_repr,
        detail=detail,
    )
    _emit(tracer, event)
    _link_undefined(value, event)


@internalcode
def trace_name(context: Context, value: t.Any, name: str, lineno: int) -> t.Any:
    """Runtime hook for a ``Name`` load.  Returns ``value`` unchanged."""
    tracer = _resolve_tracer(context)
    if tracer is not None:
        _record_access(tracer, "name", name, name, context, lineno, value)
    return value


@internalcode
def trace_attr(
    context: Context,
    obj: t.Any,
    attribute: str,
    path: str,
    lineno: int,
) -> t.Any:
    """Runtime hook for ``obj.attribute``; delegates to
    :meth:`Environment.getattr` so sandbox and custom environments keep
    their behavior.  Returns the looked-up value unchanged.
    """
    tracer = _resolve_tracer(context)
    try:
        value = context.environment.getattr(obj, attribute)
    except Exception as exc:
        if tracer is not None:
            event = TraceEvent(
                kind="attr",
                path=path,
                template=_template_name(context),
                lineno=lineno,
                status="error",
                segment=attribute,
                detail=f"{type(exc).__name__}: {exc}",
            )
            _emit_safe(tracer, event)
        raise
    if tracer is not None:
        _record_access(tracer, "attr", path, attribute, context, lineno, value)
    return value


@internalcode
def trace_item(
    context: Context,
    obj: t.Any,
    key: t.Any,
    path: str,
    lineno: int,
) -> t.Any:
    """Runtime hook for ``obj[key]``; delegates to
    :meth:`Environment.getitem`.  Returns the looked-up value unchanged."""
    tracer = _resolve_tracer(context)
    try:
        value = context.environment.getitem(obj, key)
    except Exception as exc:
        if tracer is not None:
            event = TraceEvent(
                kind="item",
                path=path,
                template=_template_name(context),
                lineno=lineno,
                status="error",
                segment=_safe_repr(key, 40),
                detail=f"{type(exc).__name__}: {exc}",
            )
            _emit_safe(tracer, event)
        raise
    if tracer is not None:
        _record_access(
            tracer,
            "item",
            path,
            _safe_repr(key, 40),
            context,
            lineno,
            value,
        )
    return value


def record_default_decision(
    value: t.Any,
    default_value: t.Any,
    boolean: bool,
    applied: bool,
) -> None:
    """Record a decision of the built-in ``default`` filter.

    The filter does not receive the context, so the active tracer is
    resolved from the render context variable.  Location information is
    taken from the link attached to an undefined input by the access
    hooks.
    """
    tracer = _active_tracer.get(_UNSET)
    if tracer is _UNSET or tracer is None:
        return

    link = getattr(value, "_jinja_trace_link", None)
    if isinstance(link, TraceLink):
        event = TraceEvent(
            kind="default",
            path=link.path,
            template=link.template,
            lineno=link.lineno,
            status="applied" if applied else "passed",
            parent_seq=link.seq,
            detail=(
                f"default filter returned {_safe_repr(default_value)}"
                if applied
                else "value was defined; default not used"
            ),
            value_type=type(default_value).__name__ if applied else None,
            value_repr=_safe_repr(default_value) if applied else None,
        )
    else:
        event = TraceEvent(
            kind="default",
            status="applied" if applied else "passed",
            detail=(
                f"default filter returned {_safe_repr(default_value)!r}"
                f" (boolean={boolean})"
                if applied
                else "value was defined; default not used"
            ),
        )
    _emit_safe(tracer, event)
