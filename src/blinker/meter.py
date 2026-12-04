"""Optional call metering and causal tracing for :class:`~blinker.Signal`.

The meter is opt-in and never changes dispatch behavior when it is not
active. It records one :class:`CallRecord` for every receiver invocation
that actually happens. Each record is billed to the owner declared with
:meth:`Signal.connect(..., owner=...) <blinker.Signal.connect>`.

Nested (re-entrant) sends inside a receiver are linked to the call that
triggered them, so a script can print the causal tree of one image
processing run. Sync ``send`` and async ``send_async`` dispatches carry
independent correlation ids and are tagged with their mode. Terminal
outcomes distinguish success, raised errors and cancellation.

Typical usage::

    meter = Meter()
    meter.attach(post_process_signal)
    post_process_signal.connect(run_plugin_a, owner="plugin-a")

    with meter:
        post_process_signal.send(image)

    print(meter.render_tree())
    print(meter.bills())

The meter only stores primitive data (owner labels, ids, names and
messages). It never stores a strong reference to a receiver, so Blinker's
weak receiver tracking is unaffected.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import threading
import time
import typing as t
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from enum import Enum
from itertools import count

from ._utilities import make_id

if t.TYPE_CHECKING:
    from .base import Signal

__all__ = [
    "CallMeter",
    "CallNode",
    "CallRecord",
    "CallStatus",
    "DEFAULT_OWNER",
    "DispatchRecord",
    "Meter",
    "OwnerBill",
    "Reconciliation",
    "Trace",
    "call_scope",
    "dispatch_scope",
]

#: Bill key used for receivers connected without an explicit ``owner``.
DEFAULT_OWNER = "unowned"


class CallStatus(str, Enum):
    """Terminal outcome of one receiver invocation."""

    SUCCESS = "success"
    """The receiver returned without raising."""

    ERROR = "error"
    """The receiver raised an exception other than cancellation."""

    CANCELLED = "cancelled"
    """The invocation was cancelled, for example via
    :class:`asyncio.CancelledError`.
    """


SYNC_MODE = "sync"
ASYNC_MODE = "async"


@dataclass
class CallRecord:
    """One actual receiver invocation.

    Every field is JSON serializable apart from the status enum, which is a
    :class:`str` subclass.
    """

    seq: int
    """Monotonic sequence number of the event within its meter."""

    event_id: str
    """Unique id of this receiver call, e.g. ``E-0007``."""

    trace_id: str
    """Correlation id of the outermost dispatch in this execution flow.
    Nested recursive dispatches share the trace id.
    """

    dispatch_id: str
    """Id of the ``send``/``send_async`` dispatch that invoked the receiver."""

    parent_dispatch_id: str | None
    """Id of the enclosing dispatch when this dispatch is nested."""

    parent_event_id: str | None
    """Id of the receiver call inside which the enclosing dispatch was
    triggered. This is the edge used to build the causal call tree.
    """

    signal_name: str
    """Name of the signal the receiver was connected to."""

    sender_repr: str
    """Short representation of the sender passed to the dispatch."""

    sender_id: t.Any
    """Stable :func:`~blinker._utilities.make_id` value of the sender."""

    mode: str
    """``"sync"`` for :meth:`Signal.send`, ``"async"`` for
    :meth:`Signal.send_async`.
    """

    owner: t.Any
    """The owner declared at connect time, or :data:`DEFAULT_OWNER`."""

    receiver_name: str
    """Best-effort ``module.qualname`` of the receiver."""

    status: CallStatus = CallStatus.SUCCESS
    """Terminal outcome; updated when the invocation finishes."""

    error_type: str | None = None
    """Exception class name when :attr:`status` is ``error`` or
    ``cancelled``.
    """

    error_message: str | None = None
    """Stringified exception when the call did not succeed."""

    result_repr: str | None = None
    """Short representation of the receiver's return value on success."""

    duration_ns: int | None = None
    """Wall-clock duration of the invocation in nanoseconds."""

    @property
    def ok(self) -> bool:
        """``True`` when the call completed successfully."""
        return self.status is CallStatus.SUCCESS

    @property
    def failed(self) -> bool:
        """``True`` when the receiver raised a non-cancellation error."""
        return self.status is CallStatus.ERROR

    @property
    def cancelled(self) -> bool:
        """``True`` when the invocation was cancelled."""
        return self.status is CallStatus.CANCELLED


@dataclass
class DispatchRecord:
    """One measured :meth:`Signal.send` or :meth:`Signal.send_async` call."""

    seq: int
    dispatch_id: str
    trace_id: str
    parent_dispatch_id: str | None
    parent_event_id: str | None
    signal_name: str
    sender_repr: str
    mode: str
    started_ns: int
    duration_ns: int | None = None
    status: CallStatus = CallStatus.SUCCESS
    error_type: str | None = None
    error_message: str | None = None
    event_count: int = 0
    """Number of receiver calls directly performed by this dispatch."""


@dataclass
class OwnerBill:
    """Per-owner accounting for one meter (or one trace)."""

    owner: t.Any
    total: int = 0
    success: int = 0
    error: int = 0
    cancelled: int = 0
    sync_calls: int = 0
    async_calls: int = 0
    nested_calls: int = 0
    """Calls triggered from inside another receiver call (recursive or
    otherwise nested).
    """


@dataclass
class CallNode:
    """A node in the causal call tree."""

    record: CallRecord
    children: list[CallNode] = field(default_factory=list)
    depth: int = 0


@dataclass
class Trace:
    """All dispatches and calls sharing one root correlation id."""

    trace_id: str
    root_mode: str
    events: list[CallRecord]
    dispatches: list[DispatchRecord]
    roots: list[CallNode]


@dataclass
class Reconciliation:
    """Cross-check that totals and per-owner bills agree."""

    events: int
    owner_billed: int
    status_accounted: int
    dispatches: int
    balanced: bool

    def raise_if_unbalanced(self) -> None:
        """Raise :class:`AssertionError` if the books do not reconcile."""
        if not self.balanced:
            raise AssertionError(
                "meter totals do not reconcile: "
                f"events={self.events}, owner_billed={self.owner_billed}, "
                f"status_accounted={self.status_accounted}"
            )


@dataclass
class _TraceState:
    trace_id: str
    dispatch_stack: tuple[str, ...] = ()
    call_stack: tuple[str, ...] = ()


#: Stack of meters activated with ``with meter:`` / :meth:`Meter.start`.
_active_meters: contextvars.ContextVar[tuple[Meter, ...] | None] = (
    contextvars.ContextVar("blinker_active_meters", default=None)
)

#: Current causal correlation state for the running execution context.
_trace_state: contextvars.ContextVar[_TraceState | None] = contextvars.ContextVar(
    "blinker_trace_state", default=None
)


def _signal_name(signal: Signal) -> str:
    name = getattr(signal, "name", None)
    if isinstance(name, str) and name:
        return name
    return type(signal).__name__


def _short_repr(value: t.Any, limit: int = 160) -> str:
    try:
        text = repr(value)
    except Exception:
        return "<unrepresentable>"
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def _owner_key(owner: t.Any) -> t.Any:
    if owner is None:
        return DEFAULT_OWNER
    try:
        hash(owner)
    except TypeError:
        return repr(owner)
    return owner


def _classify_exception(
    exc: BaseException | None,
) -> tuple[CallStatus, str | None, str | None]:
    if exc is None:
        return CallStatus.SUCCESS, None, None
    if isinstance(exc, asyncio.CancelledError):
        return CallStatus.CANCELLED, type(exc).__name__, _short_repr(str(exc) or exc)
    return CallStatus.ERROR, type(exc).__name__, _short_repr(str(exc) or exc)


class _NullCall:
    """No-op call handle used when no meter is active."""

    __slots__ = ()

    def succeed(self, result: t.Any = None) -> None:
        return None


_NULL_CALL = _NullCall()


class _CallHandle:
    """Handle passed to the instrumented call site to record the result."""

    __slots__ = ("record",)

    def __init__(self, record: CallRecord) -> None:
        self.record = record

    def succeed(self, result: t.Any = None) -> None:
        if result is not None:
            self.record.result_repr = _short_repr(result)


class Meter:
    """Collect :class:`CallRecord` events for Blinker dispatches.

    A meter is optional and isolated: create one per image-processing run
    (or per backend service) and activate it either as a context manager,
    with :meth:`start`/:meth:`stop`, or by attaching it to specific signals
    with :meth:`attach`.
    """

    def __init__(self, name: str | None = None) -> None:
        self.name = name or f"meter-{id(self) & 0xFFFF:04x}"
        self._events: list[CallRecord] = []
        self._dispatches: list[DispatchRecord] = []
        self._attached: set[Signal] = set()
        self._lock = threading.RLock()
        self._event_counter = count(1)
        self._dispatch_counter = count(1)
        self._trace_counter = count(1)
        self._activation_token: contextvars.Token[tuple[Meter, ...] | None] | None = (
            None
        )

    # -- activation -------------------------------------------------------

    def start(self) -> Meter:
        """Activate this meter for the current context.

        All signals dispatched in the same context (including nested and
        recursive sends) are recorded. Prefer the ``with meter:`` form.
        """
        if self._activation_token is not None:
            raise RuntimeError("This Meter is already active in this context.")
        active = _active_meters.get() or ()
        self._activation_token = _active_meters.set((*active, self))
        return self

    #: Alias for :meth:`start` for backends that "install" instrumentation.
    install = start

    def stop(self) -> None:
        """Deactivate a meter started with :meth:`start`."""
        if self._activation_token is None:
            return
        _active_meters.reset(self._activation_token)
        self._activation_token = None

    #: Alias for :meth:`stop`.
    uninstall = stop

    def __enter__(self) -> Meter:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: t.Any,
    ) -> None:
        self.stop()

    def attach(self, signal: Signal) -> Signal:
        """Bind this meter to ``signal`` even without a context manager.

        This is useful for long-running services and worker threads, where
        context activation is not inherited. The meter records every dispatch
        on the attached signal. Multiple signals may be attached to one meter.
        """
        signal._blinker_meter = self
        self._attached.add(signal)
        return signal

    #: Alias for :meth:`attach`.
    watch = attach

    def detach(self, signal: Signal) -> None:
        """Remove an :meth:`attach` binding from ``signal``."""
        if getattr(signal, "_blinker_meter", None) is self:
            signal._blinker_meter = None
        self._attached.discard(signal)

    def detach_all(self) -> None:
        """Detach this meter from every signal it is attached to."""
        for signal in list(self._attached):
            self.detach(signal)

    # -- instrumentation --------------------------------------------------

    @contextmanager
    def dispatch(
        self, signal: Signal, sender: t.Any, mode: str
    ) -> t.Iterator[DispatchRecord]:
        state = _trace_state.get()
        if state is None:
            trace_id = f"T-{next(self._trace_counter):04d}"
            parent_dispatch_id: str | None = None
            parent_event_id: str | None = None
            base_state = _TraceState(trace_id=trace_id)
        else:
            trace_id = state.trace_id
            parent_dispatch_id = (
                state.dispatch_stack[-1] if state.dispatch_stack else None
            )
            parent_event_id = state.call_stack[-1] if state.call_stack else None
            base_state = state

        dispatch_seq = next(self._dispatch_counter)
        dispatch_id = f"D-{dispatch_seq:04d}"
        record = DispatchRecord(
            seq=dispatch_seq,
            dispatch_id=dispatch_id,
            trace_id=trace_id,
            parent_dispatch_id=parent_dispatch_id,
            parent_event_id=parent_event_id,
            signal_name=_signal_name(signal),
            sender_repr=_short_repr(sender),
            mode=mode,
            started_ns=time.perf_counter_ns(),
        )
        with self._lock:
            self._dispatches.append(record)

        token = _trace_state.set(
            replace(
                base_state, dispatch_stack=(*base_state.dispatch_stack, dispatch_id)
            )
        )
        started = record.started_ns
        try:
            yield record
        except BaseException as exc:
            self._finish_dispatch(record, started, exc)
            raise
        else:
            self._finish_dispatch(record, started, None)
        finally:
            _trace_state.reset(token)

    def _finish_dispatch(
        self,
        record: DispatchRecord,
        started_ns: int,
        exc: BaseException | None,
    ) -> None:
        status, error_type, error_message = _classify_exception(exc)
        record.duration_ns = time.perf_counter_ns() - started_ns
        record.status = status
        record.error_type = error_type
        record.error_message = error_message
        with self._lock:
            record.event_count = sum(
                1 for event in self._events if event.dispatch_id == record.dispatch_id
            )

    @contextmanager
    def call(
        self,
        signal: Signal,
        receiver: t.Callable[..., t.Any],
        owner: t.Any,
        mode: str,
        sender: t.Any,
    ) -> t.Iterator[_CallHandle]:
        state = _trace_state.get()
        event_seq = next(self._event_counter)
        event_id = f"E-{event_seq:04d}"

        if state is None:
            trace_id = f"T-{next(self._trace_counter):04d}"
            dispatch_id = ""
            parent_event_id: str | None = None
            new_state = _TraceState(trace_id=trace_id, call_stack=(event_id,))
        else:
            trace_id = state.trace_id
            dispatch_id = state.dispatch_stack[-1] if state.dispatch_stack else None
            parent_event_id = state.call_stack[-1] if state.call_stack else None
            new_state = replace(state, call_stack=(*state.call_stack, event_id))

        record = CallRecord(
            seq=event_seq,
            event_id=event_id,
            trace_id=trace_id,
            dispatch_id=dispatch_id or "",
            parent_dispatch_id=(
                state.dispatch_stack[-2]
                if state and len(state.dispatch_stack) >= 2
                else None
            ),
            parent_event_id=parent_event_id,
            signal_name=_signal_name(signal),
            sender_repr=_short_repr(sender),
            sender_id=make_id(sender),
            mode=mode,
            owner=_owner_key(owner),
            receiver_name=_receiver_name(receiver),
        )
        with self._lock:
            self._events.append(record)

        token = _trace_state.set(new_state)
        started = time.perf_counter_ns()
        handle = _CallHandle(record)
        try:
            yield handle
        except BaseException as exc:
            record.duration_ns = time.perf_counter_ns() - started
            record.status, record.error_type, record.error_message = (
                _classify_exception(exc)
            )
            raise
        else:
            record.duration_ns = time.perf_counter_ns() - started
        finally:
            _trace_state.reset(token)

    # -- reading the books ------------------------------------------------

    @property
    def events(self) -> list[CallRecord]:
        """All recorded call events in invocation order."""
        with self._lock:
            return list(self._events)

    @property
    def records(self) -> list[CallRecord]:
        """Alias for :attr:`events`."""
        return self.events

    @property
    def dispatches(self) -> list[DispatchRecord]:
        """All measured dispatches in start order."""
        with self._lock:
            return list(self._dispatches)

    def clear(self) -> None:
        """Remove all records and restart id sequences."""
        with self._lock:
            self._events.clear()
            self._dispatches.clear()
            self._event_counter = count(1)
            self._dispatch_counter = count(1)
            self._trace_counter = count(1)

    def by_status(self, trace_id: str | None = None) -> dict[CallStatus, int]:
        """Count events by terminal :class:`CallStatus`."""
        counts = {status: 0 for status in CallStatus}
        for event in self.events:
            if trace_id is not None and event.trace_id != trace_id:
                continue
            counts[event.status] += 1
        return counts

    def counts_by_owner(self, trace_id: str | None = None) -> dict[t.Any, int]:
        """Return ``{owner: number_of_actual_calls}``."""
        counts: dict[t.Any, int] = {}
        for bill in self.bills(trace_id).values():
            key = bill.owner
            counts[key] = counts.get(key, 0) + bill.total
        return counts

    def bills(self, trace_id: str | None = None) -> dict[t.Any, OwnerBill]:
        """Return the per-owner bill, including outcome and mode splits."""
        bills: dict[t.Any, OwnerBill] = {}
        for event in self.events:
            if trace_id is not None and event.trace_id != trace_id:
                continue
            bill = bills.get(event.owner)
            if bill is None:
                bill = OwnerBill(owner=event.owner)
                bills[event.owner] = bill
            bill.total += 1
            if event.status is CallStatus.SUCCESS:
                bill.success += 1
            elif event.status is CallStatus.ERROR:
                bill.error += 1
            else:
                bill.cancelled += 1
            if event.mode == ASYNC_MODE:
                bill.async_calls += 1
            else:
                bill.sync_calls += 1
            if event.parent_event_id is not None:
                bill.nested_calls += 1
        return bills

    def reconcile(self, trace_id: str | None = None) -> Reconciliation:
        """Check that total events equal both owner and status sums."""
        events = [
            event
            for event in self.events
            if trace_id is None or event.trace_id == trace_id
        ]
        owner_total = sum(bill.total for bill in self.bills(trace_id).values())
        status_total = sum(self.by_status(trace_id).values())
        with self._lock:
            dispatch_total = sum(
                1
                for dispatch in self._dispatches
                if trace_id is None or dispatch.trace_id == trace_id
            )
        return Reconciliation(
            events=len(events),
            owner_billed=owner_total,
            status_accounted=status_total,
            dispatches=dispatch_total,
            balanced=len(events) == owner_total == status_total,
        )

    def assert_reconciled(self, trace_id: str | None = None) -> None:
        """Assert :meth:`reconcile` is balanced."""
        self.reconcile(trace_id).raise_if_unbalanced()

    # -- causal tree ------------------------------------------------------

    def tree(self, trace_id: str | None = None) -> list[CallNode]:
        """Build the causal call forest.

        Nodes are linked through ``parent_event_id``. With no argument, all
        traces are included; pass a trace id for one image/run.
        """
        events = [
            event
            for event in self.events
            if trace_id is None or event.trace_id == trace_id
        ]
        nodes: dict[str, CallNode] = {
            event.event_id: CallNode(record=event) for event in events
        }
        roots: list[CallNode] = []
        for event in events:
            node = nodes[event.event_id]
            parent = nodes.get(event.parent_event_id) if event.parent_event_id else None
            if parent is None:
                roots.append(node)
            else:
                node.depth = parent.depth + 1
                parent.children.append(node)
        return roots

    def traces(self) -> list[Trace]:
        """Group dispatches and call trees by root correlation id."""
        trace_ids: list[str] = []
        events_by_trace: dict[str, list[CallRecord]] = {}
        for event in self.events:
            if event.trace_id not in events_by_trace:
                events_by_trace[event.trace_id] = []
                trace_ids.append(event.trace_id)
            events_by_trace[event.trace_id].append(event)

        dispatches_by_trace: dict[str, list[DispatchRecord]] = {}
        for dispatch in self.dispatches:
            dispatches_by_trace.setdefault(dispatch.trace_id, []).append(dispatch)

        traces: list[Trace] = []
        for trace_id in trace_ids:
            trace_events = events_by_trace[trace_id]
            root_mode = trace_events[0].mode if trace_events else SYNC_MODE
            nodes: dict[str, CallNode] = {
                event.event_id: CallNode(record=event) for event in trace_events
            }
            roots: list[CallNode] = []
            for event in trace_events:
                node = nodes[event.event_id]
                parent = (
                    nodes.get(event.parent_event_id) if event.parent_event_id else None
                )
                if parent is None:
                    roots.append(node)
                else:
                    node.depth = parent.depth + 1
                    parent.children.append(node)
            traces.append(
                Trace(
                    trace_id=trace_id,
                    root_mode=root_mode,
                    events=trace_events,
                    dispatches=dispatches_by_trace.get(trace_id, []),
                    roots=roots,
                )
            )
        return traces

    def render_tree(self, trace_id: str | None = None) -> str:
        """Render the causal call forest as an indented Unicode tree."""
        if trace_id is not None:
            roots = self.tree(trace_id)
            header = f"Trace {trace_id}"
            lines = [header] if roots else []
            _render_forest(roots, lines)
            return "\n".join(lines)

        traces = self.traces()
        if not traces:
            return "(no meter events)"
        sections: list[str] = []
        for trace in traces:
            lines = [
                f"Trace {trace.trace_id} (root mode: {trace.root_mode}, "
                f"calls: {len(trace.events)}, dispatches: {len(trace.dispatches)})"
            ]
            _render_forest(trace.roots, lines)
            sections.append("\n".join(lines))
        return "\n".join(sections)

    def format_bills(self, trace_id: str | None = None) -> str:
        """Render the per-owner bills as a aligned text table."""
        bills = list(self.bills(trace_id).values())
        headers = (
            "owner",
            "total",
            "success",
            "error",
            "cancelled",
            "sync",
            "async",
            "nested",
        )
        rows: list[list[str]] = [
            [
                str(bill.owner),
                str(bill.total),
                str(bill.success),
                str(bill.error),
                str(bill.cancelled),
                str(bill.sync_calls),
                str(bill.async_calls),
                str(bill.nested_calls),
            ]
            for bill in bills
        ]
        widths = [len(header) for header in headers]
        for row in rows:
            for index, cell in enumerate(row):
                widths[index] = max(widths[index], len(cell))

        def format_row(row: list[str]) -> str:
            return "  ".join(
                cell.ljust(widths[index]) for index, cell in enumerate(row)
            ).rstrip()

        lines = [format_row(list(headers))]
        lines.append("  ".join("-" * width for width in widths))
        lines.extend(format_row(row) for row in rows)
        reconciliation = self.reconcile(trace_id)
        lines.append(
            f"total={reconciliation.events} "
            f"owner_sum={reconciliation.owner_billed} "
            f"status_sum={reconciliation.status_accounted} "
            f"balanced={reconciliation.balanced}"
        )
        return "\n".join(lines)

    def report(self, trace_id: str | None = None) -> str:
        """Return a human-readable troubleshooting report (tree + bills)."""
        title = f"Blinker call meter: {self.name}"
        if trace_id is not None:
            title += f" (trace {trace_id})"
        return (
            f"{title}\n"
            f"{'-' * len(title)}\n"
            f"{self.render_tree(trace_id)}\n\n"
            f"Owner bills\n"
            f"{self.format_bills(trace_id)}\n"
        )

    # -- serialization ----------------------------------------------------

    def snapshot(self, trace_id: str | None = None) -> dict[str, t.Any]:
        """Return a JSON-serializable snapshot of events, dispatches and bills."""
        reconciliation = self.reconcile(trace_id)
        return {
            "meter": self.name,
            "reconciliation": {
                "events": reconciliation.events,
                "owner_billed": reconciliation.owner_billed,
                "status_accounted": reconciliation.status_accounted,
                "dispatches": reconciliation.dispatches,
                "balanced": reconciliation.balanced,
            },
            "events": [
                _record_to_dict(event)
                for event in self.events
                if trace_id is None or event.trace_id == trace_id
            ],
            "dispatches": [
                _dispatch_to_dict(dispatch)
                for dispatch in self.dispatches
                if trace_id is None or dispatch.trace_id == trace_id
            ],
            "bills": {
                str(key): _bill_to_dict(bill)
                for key, bill in self.bills(trace_id).items()
            },
        }

    def to_json(self, trace_id: str | None = None, indent: int | None = 2) -> str:
        """Serialize :meth:`snapshot` to JSON."""
        return json.dumps(
            self.snapshot(trace_id), ensure_ascii=False, indent=indent, default=str
        )


#: Descriptive alias; the feature is commonly called a call meter.
CallMeter = Meter


def _receiver_name(receiver: t.Callable[..., t.Any]) -> str:
    qualname = getattr(receiver, "__qualname__", None)
    name = getattr(receiver, "__name__", None)
    label = qualname or name or repr(receiver)
    module = getattr(receiver, "__module__", None)
    if isinstance(module, str) and module and module != "builtins" and "." not in label:
        return f"{module}.{label}"
    return str(label)


def _format_node(record: CallRecord) -> str:
    parts = [
        f"owner={record.owner}",
        f"receiver={record.receiver_name}",
        f"signal={record.signal_name}",
        f"mode={record.mode}",
        f"{record.status.value}",
        record.event_id,
    ]
    if record.parent_event_id is not None:
        parts.append("nested")
    if record.status is CallStatus.ERROR or record.status is CallStatus.CANCELLED:
        detail = record.error_type or ""
        if record.error_message:
            detail = f"{detail}: {record.error_message}"
        if detail:
            parts.append(detail)
    elif record.result_repr is not None:
        parts.append(f"result={record.result_repr}")
    return " · ".join(parts)


def _render_forest(nodes: list[CallNode], lines: list[str]) -> None:
    for index, node in enumerate(nodes):
        _render_node(node, "", index == len(nodes) - 1, lines)


def _render_node(node: CallNode, prefix: str, is_last: bool, lines: list[str]) -> None:
    connector = "└─ " if is_last else "├─ "
    lines.append(f"{prefix}{connector}{_format_node(node.record)}")
    child_prefix = f"{prefix}   " if is_last else f"{prefix}│  "
    for index, child in enumerate(node.children):
        _render_node(child, child_prefix, index == len(node.children) - 1, lines)


def _record_to_dict(record: CallRecord) -> dict[str, t.Any]:
    return {
        "seq": record.seq,
        "event_id": record.event_id,
        "trace_id": record.trace_id,
        "dispatch_id": record.dispatch_id,
        "parent_dispatch_id": record.parent_dispatch_id,
        "parent_event_id": record.parent_event_id,
        "signal_name": record.signal_name,
        "sender_repr": record.sender_repr,
        "sender_id": record.sender_id,
        "mode": record.mode,
        "owner": record.owner
        if not isinstance(record.owner, Enum)
        else record.owner.value,
        "receiver_name": record.receiver_name,
        "status": record.status.value,
        "error_type": record.error_type,
        "error_message": record.error_message,
        "result_repr": record.result_repr,
        "duration_ns": record.duration_ns,
    }


def _dispatch_to_dict(dispatch: DispatchRecord) -> dict[str, t.Any]:
    return {
        "seq": dispatch.seq,
        "dispatch_id": dispatch.dispatch_id,
        "trace_id": dispatch.trace_id,
        "parent_dispatch_id": dispatch.parent_dispatch_id,
        "parent_event_id": dispatch.parent_event_id,
        "signal_name": dispatch.signal_name,
        "sender_repr": dispatch.sender_repr,
        "mode": dispatch.mode,
        "duration_ns": dispatch.duration_ns,
        "status": dispatch.status.value,
        "error_type": dispatch.error_type,
        "error_message": dispatch.error_message,
        "event_count": dispatch.event_count,
    }


def _bill_to_dict(bill: OwnerBill) -> dict[str, t.Any]:
    return {
        "owner": bill.owner,
        "total": bill.total,
        "success": bill.success,
        "error": bill.error,
        "cancelled": bill.cancelled,
        "sync_calls": bill.sync_calls,
        "async_calls": bill.async_calls,
        "nested_calls": bill.nested_calls,
    }


@contextmanager
def dispatch_scope(
    signal: Signal, sender: t.Any, mode: str
) -> t.Iterator[Meter | None]:
    """Resolve the active meter for ``signal`` and open its dispatch frame.

    Yields ``None`` when metering is disabled, so call sites need no
    conditional bookkeeping.
    """
    meter = _resolve_meter(signal)
    if meter is None:
        yield None
        return
    with meter.dispatch(signal, sender, mode):
        yield meter


@contextmanager
def call_scope(
    meter: Meter | None,
    signal: Signal,
    receiver: t.Callable[..., t.Any],
    owner: t.Any,
    mode: str,
    sender: t.Any,
) -> t.Iterator[_CallHandle | _NullCall]:
    """Open one receiver-call record around the actual invocation."""
    if meter is None:
        yield _NULL_CALL
        return
    with meter.call(signal, receiver, owner, mode, sender) as handle:
        yield handle


def _resolve_meter(signal: Signal) -> Meter | None:
    active = _active_meters.get()
    if active:
        return active[-1]
    attached = getattr(signal, "_blinker_meter", None)
    if isinstance(attached, Meter):
        return attached
    return None
