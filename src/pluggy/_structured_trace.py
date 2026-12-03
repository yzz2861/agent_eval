"""
Structured, startable/stoppable tracing for hook calls.

The legacy :mod:`pluggy._tracing` machinery is text oriented (``TagTracer``
writers/processors and indented lines).  This module adds a structured
alternative: every layer of a hook call emits a :class:`TraceEvent` record
carrying the call site that triggered the hook, the concrete
:class:`~pluggy.HookImpl` that actually ran, first-result short-circuiting
and value changes performed by wrappers.

Recursive/re-entrant hook calls are correlated through a context-local span
stack, so a nested call (for example a ``firstresult`` implementation that
invokes the same hook again) gets its own ``call_id``/``depth`` and a
``parent_call_id`` pointing at the outer call.  The rendered tree makes it
possible to tell which implementation produced each layer's result.

Tracing is best effort: event construction, value rendering and user supplied
sinks are all guarded.  A failing trace callback is recorded on the tracer
but can never change the hook's business result.
"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from contextlib import contextmanager
import contextvars
import json
import linecache
import sys
import threading
import time
from typing import Any
from typing import Final
from typing import Protocol
from typing import TextIO
from typing import TypeAlias

from ._tracing import _safe_repr


class TraceKind:
    """Canonical :attr:`TraceEvent.kind` values."""

    CALL_START: Final = "hook_call_start"
    CALL_END: Final = "hook_call_end"
    IMPL_START: Final = "hook_impl_start"
    IMPL_RESULT: Final = "hook_impl_result"
    IMPL_ERROR: Final = "hook_impl_error"
    WRAPPER_RESULT: Final = "wrapper_result"
    WRAPPER_ERROR: Final = "wrapper_error"
    SHORT_CIRCUIT: Final = "firstresult_short_circuit"
    TRACE_ERROR: Final = "trace_callback_error"


class TraceEvent(dict[str, Any]):
    """One structured trace record.

    Events are mappings (``event["kind"]``) and also support attribute
    access (``event.kind``).  Every value stored in the mapping is JSON
    serializable, so ``json.dumps(event)`` works directly; use
    :meth:`to_jsonable` for an explicit plain copy.
    """

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def to_jsonable(self) -> dict[str, Any]:
        """Return a plain JSON-serializable copy of the event."""
        return dict(self)


#: A sink receives every structured event while tracing is active.
TraceSink: TypeAlias = Callable[[TraceEvent], None]


class CallSpan:
    """Correlation identity of one (possibly nested) hook call."""

    __slots__ = ("call_id", "depth", "hook_name", "parent_id", "root_id")

    def __init__(
        self,
        *,
        call_id: str,
        root_id: str,
        parent_id: str | None,
        depth: int,
        hook_name: str,
    ) -> None:
        self.call_id = call_id
        self.root_id = root_id
        self.parent_id = parent_id
        self.depth = depth
        self.hook_name = hook_name


class _CallTrace(Protocol):
    """Per-execution trace handle used by the multicall engine."""

    def impl_started(self, hook_impl: Any, *, kind: str, index: int) -> None: ...

    def impl_result(self, hook_impl: Any, result: object) -> None: ...

    def impl_failed(
        self, hook_impl: Any | None, exc: BaseException, *, phase: str
    ) -> None: ...

    def short_circuited(
        self, hook_impl: Any, result: object, *, remaining: int
    ) -> None: ...

    def wrapper_completed(
        self, hook_impl: Any, *, before: object, after: object
    ) -> None: ...

    def wrapper_failed(self, hook_impl: Any, exc: BaseException) -> None: ...

    def call_finished(
        self, *, result: object | None, exception: BaseException | None
    ) -> None: ...

    def call_failed(self, exc: BaseException) -> None: ...

    def close(self) -> None: ...


class _NullCallTrace:
    """No-op handle returned when no structured tracer is active."""

    def impl_started(self, hook_impl: Any, *, kind: str, index: int) -> None: ...

    def impl_result(self, hook_impl: Any, result: object) -> None: ...

    def impl_failed(
        self, hook_impl: Any | None, exc: BaseException, *, phase: str
    ) -> None: ...

    def short_circuited(
        self, hook_impl: Any, result: object, *, remaining: int
    ) -> None: ...

    def wrapper_completed(
        self, hook_impl: Any, *, before: object, after: object
    ) -> None: ...

    def wrapper_failed(self, hook_impl: Any, exc: BaseException) -> None: ...

    def call_finished(
        self, *, result: object | None, exception: BaseException | None
    ) -> None: ...

    def call_failed(self, exc: BaseException) -> None: ...

    def close(self) -> None: ...


_NULL_CALL_TRACE: Final[_CallTrace] = _NullCallTrace()


#: The tracer active for the current context (set by PluginManager._hookexec).
_tracer_var: contextvars.ContextVar[StructuredTracer | None] = contextvars.ContextVar(
    "pluggy_structured_tracer", default=None
)

#: Stack of open call spans for the current context (recursion correlation).
_span_stack_var: contextvars.ContextVar[tuple[CallSpan, ...] | None] = (
    contextvars.ContextVar("pluggy_structured_span_stack", default=None)
)

#: Fallback tracer started without a PluginManager (direct _multicall use).
_global_tracer: StructuredTracer | None = None
_global_lock = threading.Lock()


@contextmanager
def tracer_context(tracer: StructuredTracer) -> Iterator[None]:
    """Make ``tracer`` the active structured tracer for the current context."""
    token = _tracer_var.set(tracer)
    try:
        yield
    finally:
        _tracer_var.reset(token)


def current_tracer() -> StructuredTracer | None:
    """Return the active tracer, or ``None`` when structured tracing is off."""
    tracer = _tracer_var.get()
    if tracer is not None and tracer.enabled:
        return tracer
    with _global_lock:
        global_tracer = _global_tracer
    if global_tracer is not None and global_tracer.enabled:
        return global_tracer
    return None


def begin_call_trace(
    hook_name: str,
    hook_impls: Sequence[Any],
    caller_kwargs: Mapping[str, object],
    firstresult: bool,
) -> _CallTrace:
    """Open a traced hook call, or return a no-op handle when disabled."""
    tracer = current_tracer()
    if tracer is None:
        return _NULL_CALL_TRACE
    return tracer._begin_call(
        hook_name=hook_name,
        hook_impls=hook_impls,
        caller_kwargs=caller_kwargs,
        firstresult=firstresult,
    )


def _clip(text: str, limit: int = 160) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _safe_value_repr(value: object) -> str:
    try:
        return _safe_repr(value)
    except Exception as exc:  # pragma: no cover - _safe_repr already guards
        return f"<unpresentable {type(value).__name__}: {type(exc).__name__}>"


def _value_info(value: object) -> dict[str, str]:
    return {"repr": _safe_value_repr(value), "type": type(value).__name__}


def _values_changed(before: object, after: object) -> bool:
    if before is after:
        return False
    try:
        return bool(before != after)
    except Exception:
        # A comparison that raises means the values are not safely equal.
        return True


def _capture_source() -> dict[str, Any] | None:
    """Describe the first non-pluggy frame that triggered the hook call."""
    try:
        frame = sys._getframe(1)
        while frame is not None:
            module_name = frame.f_globals.get("__name__", "")
            if not (isinstance(module_name, str) and module_name.startswith("pluggy")):
                filename = frame.f_code.co_filename
                lineno = frame.f_lineno
                code_line = linecache.getline(filename, lineno).strip()
                module = module_name if isinstance(module_name, str) else None
                return {
                    "file": filename,
                    "line": lineno,
                    "function": frame.f_code.co_name,
                    "module": module,
                    "code": code_line or None,
                    "location": f"{filename}:{lineno} in {frame.f_code.co_name}",
                }
            frame = frame.f_back
    except Exception:
        return None
    return None


def _impl_descriptor(hook_impl: Any) -> dict[str, Any]:
    function = getattr(hook_impl, "function", None)
    code = getattr(function, "__code__", None)
    return {
        "plugin_name": getattr(hook_impl, "plugin_name", None),
        "plugin_repr": _safe_value_repr(getattr(hook_impl, "plugin", None)),
        "impl_name": getattr(function, "__name__", type(function).__name__),
        "impl_qualname": getattr(function, "__qualname__", None),
        "impl_module": getattr(function, "__module__", None),
        "impl_file": getattr(code, "co_filename", None),
        "impl_line": getattr(code, "co_firstlineno", None),
        "is_wrapper": bool(getattr(hook_impl, "wrapper", False)),
        "is_hookwrapper": bool(getattr(hook_impl, "hookwrapper", False)),
        "tryfirst": bool(getattr(hook_impl, "tryfirst", False)),
        "trylast": bool(getattr(hook_impl, "trylast", False)),
    }


def render_trace_tree(events: Sequence[TraceEvent]) -> str:
    """Render structured events as an indented, layer-aware text tree.

    Nesting is taken from each event's ``depth`` and ``call_id`` so the two
    layers of a recursive ``firstresult`` call stay distinguishable.
    """
    lines: list[str] = []
    for event in events:
        kind = event.get("kind", "")
        depth = int(event.get("depth") or 0)
        indent = "  " * depth
        call_id = event.get("call_id", "?")

        if kind == TraceKind.CALL_START:
            source = event.get("source") or {}
            location = source.get("location") if isinstance(source, dict) else None
            lines.append(
                f"{indent}▶ [{call_id}] {event.get('hook_name')} "
                f"firstresult={event.get('firstresult')} "
                f"<- {location or '<unknown source>'}"
            )
        elif kind == TraceKind.CALL_END:
            if event.get("exception_type"):
                lines.append(
                    f"{indent}◀ [{call_id}] {event.get('hook_name')} "
                    f"raised {event['exception_type']}: "
                    f"{_clip(str(event.get('exception_repr')), 120)}"
                )
            else:
                lines.append(
                    f"{indent}◀ [{call_id}] {event.get('hook_name')} "
                    f"-> {_clip(str(event.get('result_repr')), 120)}"
                )
        elif kind == TraceKind.IMPL_START:
            impl_kind = event.get("impl_kind", "plain")
            lines.append(
                f"{indent}  ├─ #{event.get('index')} "
                f"{event.get('plugin_name')}.{event.get('impl_name')} "
                f"[{impl_kind}] @ {event.get('impl_file')}:{event.get('impl_line')}"
            )
        elif kind == TraceKind.IMPL_RESULT:
            duration = event.get("duration_ns")
            duration_ms = (
                f" ({int(duration) / 1_000_000:.3f}ms)"
                if isinstance(duration, int)
                else ""
            )
            lines.append(
                f"{indent}  │  ↳ {_clip(str(event.get('value_repr')), 120)}"
                f"{duration_ms}"
            )
        elif kind == TraceKind.IMPL_ERROR:
            lines.append(
                f"{indent}  ✗ {event.get('plugin_name')}.{event.get('impl_name')} "
                f"({event.get('phase')}) raised {event.get('error_type')}: "
                f"{_clip(str(event.get('error_repr')), 120)}"
            )
        elif kind == TraceKind.SHORT_CIRCUIT:
            lines.append(
                f"{indent}  ⚡ short-circuit: "
                f"{event.get('winning_plugin_name')}.{event.get('winning_impl')} "
                f"produced {_clip(str(event.get('value_repr')), 120)}; "
                f"{event.get('remaining')} implementation(s) not run"
            )
        elif kind == TraceKind.WRAPPER_RESULT:
            if event.get("changed"):
                lines.append(
                    f"{indent}  ↺ {event.get('plugin_name')}.{event.get('impl_name')} "
                    f"changed value: {_clip(str(event.get('before_repr')), 80)} "
                    f"→ {_clip(str(event.get('after_repr')), 80)}"
                )
            else:
                after = _clip(str(event.get("after_repr")), 120)
                lines.append(
                    f"{indent}  ↺ {event.get('plugin_name')}.{event.get('impl_name')} "
                    f"passed value unchanged: {after}"
                )
        elif kind == TraceKind.WRAPPER_ERROR:
            label = f"{event.get('plugin_name')}.{event.get('impl_name')}"
            error_repr = _clip(str(event.get("error_repr")), 120)
            lines.append(
                f"{indent}  ✗ wrapper {label} "
                f"raised {event.get('error_type')}: {error_repr}"
            )
        elif kind == TraceKind.TRACE_ERROR:
            lines.append(
                f"{indent}! trace callback {event.get('sink')} failed: "
                f"{event.get('error_type')}: {_clip(str(event.get('error_repr')), 120)}"
            )
    return "\n".join(lines)


class JsonLinesSink:
    """Sink that writes one JSON object per event to a text stream."""

    def __init__(self, stream: TextIO, *, flush: bool = True) -> None:
        self._stream = stream
        self._flush = flush

    def __call__(self, event: TraceEvent) -> None:
        self._stream.write(
            json.dumps(event.to_jsonable(), ensure_ascii=False, default=str) + "\n"
        )
        if self._flush:
            self._stream.flush()


class CallTraceHandle:
    """Correlates all events emitted while one ``_multicall`` runs."""

    def __init__(
        self,
        tracer: StructuredTracer,
        span: CallSpan,
        token: contextvars.Token[tuple[CallSpan, ...] | None],
        source: dict[str, Any] | None,
        firstresult: bool,
        impl_count: int,
        caller_kwargs: Mapping[str, object],
    ) -> None:
        self._tracer = tracer
        self.span = span
        self._token = token
        self._start_ns = time.perf_counter_ns()
        self._finished = False
        self._impl_starts: dict[int, int] = {}
        self._execution_index = 0

        arguments = {
            str(name): _safe_value_repr(value) for name, value in caller_kwargs.items()
        }
        argument_types = {
            str(name): type(value).__name__ for name, value in caller_kwargs.items()
        }
        self._emit(
            TraceKind.CALL_START,
            firstresult=firstresult,
            impl_count=impl_count,
            source=source,
            arguments=arguments,
            argument_types=argument_types,
        )

    def _emit(self, kind: str, **fields: Any) -> TraceEvent:
        return self._tracer.emit(
            kind,
            trace_id=self.span.root_id,
            call_id=self.span.call_id,
            parent_call_id=self.span.parent_id,
            depth=self.span.depth,
            hook_name=self.span.hook_name,
            **fields,
        )

    def impl_started(self, hook_impl: Any, *, kind: str, index: int) -> None:
        self._execution_index = index
        self._impl_starts[id(hook_impl)] = time.perf_counter_ns()
        self._emit(
            TraceKind.IMPL_START,
            index=index,
            impl_kind=kind,
            **_impl_descriptor(hook_impl),
        )

    def impl_result(self, hook_impl: Any, result: object) -> None:
        started = self._impl_starts.pop(id(hook_impl), None)
        duration_ns = time.perf_counter_ns() - started if started is not None else None
        info = _value_info(result)
        self._emit(
            TraceKind.IMPL_RESULT,
            duration_ns=duration_ns,
            value_repr=info["repr"],
            value_type=info["type"],
            returned_none=result is None,
            **_impl_descriptor(hook_impl),
        )

    def impl_failed(
        self, hook_impl: Any | None, exc: BaseException, *, phase: str
    ) -> None:
        if hook_impl is not None:
            self._impl_starts.pop(id(hook_impl), None)
        self._emit(
            TraceKind.IMPL_ERROR,
            phase=phase,
            error_type=type(exc).__name__,
            error_repr=_safe_value_repr(exc),
            **(_impl_descriptor(hook_impl) if hook_impl is not None else {}),
        )

    def short_circuited(
        self, hook_impl: Any, result: object, *, remaining: int
    ) -> None:
        info = _value_info(result)
        descriptor = _impl_descriptor(hook_impl)
        self._emit(
            TraceKind.SHORT_CIRCUIT,
            remaining=remaining,
            value_repr=info["repr"],
            value_type=info["type"],
            winning_plugin_name=descriptor.get("plugin_name"),
            winning_impl=descriptor.get("impl_name"),
            **descriptor,
        )

    def wrapper_completed(
        self, hook_impl: Any, *, before: object, after: object
    ) -> None:
        before_info = _value_info(before)
        after_info = _value_info(after)
        descriptor = _impl_descriptor(hook_impl)
        style = "old_wrapper" if descriptor.get("is_hookwrapper") else "wrapper"
        changed = _values_changed(before, after)
        self._emit(
            TraceKind.WRAPPER_RESULT,
            wrapper_style=style,
            changed=changed,
            before_repr=before_info["repr"],
            before_type=before_info["type"],
            after_repr=after_info["repr"],
            after_type=after_info["type"],
            **descriptor,
        )

    def wrapper_failed(self, hook_impl: Any, exc: BaseException) -> None:
        self._emit(
            TraceKind.WRAPPER_ERROR,
            error_type=type(exc).__name__,
            error_repr=_safe_value_repr(exc),
            **_impl_descriptor(hook_impl),
        )

    def call_finished(
        self, *, result: object | None, exception: BaseException | None
    ) -> None:
        if self._finished:
            return
        self._finished = True
        duration_ns = time.perf_counter_ns() - self._start_ns
        if exception is not None:
            self._emit(
                TraceKind.CALL_END,
                duration_ns=duration_ns,
                result_repr=None,
                result_type=None,
                exception_type=type(exception).__name__,
                exception_repr=_safe_value_repr(exception),
            )
        else:
            info = _value_info(result)
            self._emit(
                TraceKind.CALL_END,
                duration_ns=duration_ns,
                result_repr=info["repr"],
                result_type=info["type"],
                exception_type=None,
                exception_repr=None,
            )

    def call_failed(self, exc: BaseException) -> None:
        self.call_finished(result=None, exception=exc)

    def close(self) -> None:
        if not self._finished:
            # An exception escaping the engine (e.g. a wrapper contract
            # failure raised inside the teardown finally) still closes the
            # span with an end event.
            self.call_finished(result=None, exception=sys.exc_info()[1])
        try:
            _span_stack_var.reset(self._token)
        except (ValueError, LookupError):
            # The context may already have been reset by an outer boundary.
            pass


class StructuredTracer:
    """Startable/stoppable collector and dispatcher for structured events.

    Usage with a :class:`~pluggy.PluginManager`::

        tracer = pm.start_structured_trace()
        pm.hook.my_hook(...)
        print(tracer.render())
        tracer.stop()

    Or as a context manager::

        with StructuredTracer(plugin_manager=pm) as tracer:
            pm.hook.my_hook(...)

    Events are stored in :attr:`events` and forwarded to every sink added
    with :meth:`add_sink` (or passed to the constructor).  A sink raising
    an exception is recorded in :attr:`errors` and does not affect hook
    execution.
    """

    def __init__(
        self,
        sink: TraceSink | Iterable[TraceSink] | None = None,
        *,
        plugin_manager: Any | None = None,
        record: bool = True,
        name: str | None = None,
    ) -> None:
        self._sinks: list[TraceSink] = []
        if sink is not None:
            if callable(sink):
                self._sinks.append(sink)
            else:
                self._sinks.extend(sink)
        self._plugin_manager: Any | None = plugin_manager
        self._record = record
        self.name: Final[str] = name or f"structured-tracer-{id(self):x}"
        self.events: list[TraceEvent] = []
        self.errors: list[Exception] = []
        self._enabled = False
        self._lock = threading.Lock()
        self._seq = 0
        self._call_seq = 0

    @property
    def enabled(self) -> bool:
        """Whether the tracer currently records and dispatches events."""
        return self._enabled

    @property
    def sinks(self) -> tuple[TraceSink, ...]:
        """The registered event sinks."""
        return tuple(self._sinks)

    def add_sink(self, sink: TraceSink) -> Callable[[], None]:
        """Register ``sink``; return an undo function removing it."""
        self._sinks.append(sink)

        def remove() -> None:
            try:
                self._sinks.remove(sink)
            except ValueError:
                pass

        return remove

    def remove_sink(self, sink: TraceSink) -> None:
        """Remove a previously registered sink."""
        try:
            self._sinks.remove(sink)
        except ValueError:
            pass

    def start(self, plugin_manager: Any | None = None) -> StructuredTracer:
        """Start tracing.  Attach to ``plugin_manager`` or become the global
        fallback when no manager is given.  Returns ``self`` for chaining.
        """
        if plugin_manager is not None:
            self._plugin_manager = plugin_manager
        self._enabled = True
        pm = self._plugin_manager
        if pm is not None:
            pm._structured_tracer = self
        else:
            global _global_tracer
            with _global_lock:
                _global_tracer = self
        return self

    def stop(self) -> None:
        """Stop tracing and detach from the plugin manager/global slot."""
        self._enabled = False
        pm = self._plugin_manager
        if pm is not None and getattr(pm, "_structured_tracer", None) is self:
            pm._structured_tracer = None
        self._plugin_manager = None
        global _global_tracer
        with _global_lock:
            if _global_tracer is self:
                _global_tracer = None

    def attach(self, plugin_manager: Any) -> None:
        """Attach this tracer to a plugin manager (tracing stays enabled)."""
        self._plugin_manager = plugin_manager
        plugin_manager._structured_tracer = self

    def detach(self) -> None:
        """Detach from the attached plugin manager."""
        pm = self._plugin_manager
        if pm is not None and getattr(pm, "_structured_tracer", None) is self:
            pm._structured_tracer = None
        self._plugin_manager = None

    def __enter__(self) -> StructuredTracer:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()

    def _next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def _new_call_id(self) -> str:
        with self._lock:
            self._call_seq += 1
            return f"call-{self._call_seq}"

    def _begin_call(
        self,
        *,
        hook_name: str,
        hook_impls: Sequence[Any],
        caller_kwargs: Mapping[str, object],
        firstresult: bool,
    ) -> CallTraceHandle:
        stack = _span_stack_var.get() or ()
        parent = stack[-1] if stack else None
        call_id = self._new_call_id()
        span = CallSpan(
            call_id=call_id,
            root_id=parent.root_id if parent is not None else call_id,
            parent_id=parent.call_id if parent is not None else None,
            depth=len(stack),
            hook_name=hook_name,
        )
        token = _span_stack_var.set((*stack, span))
        source = _capture_source()
        return CallTraceHandle(
            self,
            span,
            token,
            source,
            firstresult,
            len(hook_impls),
            caller_kwargs,
        )

    def emit(self, kind: str, **fields: Any) -> TraceEvent:
        """Build, store and dispatch one event.  This never raises."""
        event = TraceEvent()
        try:
            event["seq"] = self._next_seq()
            event["kind"] = kind
            event["tracer"] = self.name
            event.update(fields)
            if self._record:
                self.events.append(event)
            self._dispatch(event)
        except Exception as exc:  # pragma: no cover - last-resort guard
            self._record_guard_error(exc)
        return event

    def _dispatch(self, event: TraceEvent) -> None:
        for sink in list(self._sinks):
            try:
                sink(event)
            except Exception as exc:
                self.errors.append(exc)
                self._record_sink_error(event, exc, sink)

    def _record_sink_error(
        self, source_event: TraceEvent, exc: Exception, sink: TraceSink
    ) -> None:
        try:
            error_event = TraceEvent()
            error_event["seq"] = self._next_seq()
            error_event["kind"] = TraceKind.TRACE_ERROR
            error_event["tracer"] = self.name
            for key in (
                "trace_id",
                "call_id",
                "parent_call_id",
                "depth",
                "hook_name",
            ):
                if key in source_event:
                    error_event[key] = source_event[key]
            error_event["related_seq"] = source_event.get("seq")
            error_event["sink"] = getattr(sink, "__name__", repr(sink))
            error_event["error_type"] = type(exc).__name__
            error_event["error_repr"] = _safe_value_repr(exc)
            if self._record:
                self.events.append(error_event)
        except Exception:
            pass

    def _record_guard_error(self, exc: Exception) -> None:
        try:
            self.errors.append(exc)
        except Exception:
            pass

    def snapshot(self) -> list[TraceEvent]:
        """Return a shallow copy of the recorded events."""
        return list(self.events)

    def clear_events(self) -> None:
        """Remove all recorded events and sink errors."""
        self.events.clear()
        self.errors.clear()

    def render(self) -> str:
        """Render the recorded events as an indented layer tree."""
        return render_trace_tree(self.events)

    def write_jsonl(self, stream: TextIO) -> None:
        """Write all recorded events as JSON Lines to ``stream``."""
        sink = JsonLinesSink(stream, flush=False)
        for event in self.events:
            sink(event)


def render_trace(events: Sequence[TraceEvent]) -> str:
    """Alias for :func:`render_trace_tree`."""
    return render_trace_tree(events)


#: Alternative names for callers that prefer a "recorder" vocabulary.
TraceRecord = TraceEvent
TraceRecorder = StructuredTracer
