import io
import json

import pytest

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import JsonLinesSink
from pluggy import PluginManager
from pluggy import StructuredTracer
from pluggy import TraceEvent
from pluggy._callers import _multicall
from pluggy._hooks import HookImpl
from pluggy._structured_trace import TraceKind


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


def _events(tracer: StructuredTracer, kind: str) -> list[TraceEvent]:
    return [event for event in tracer.events if event["kind"] == kind]


def _register_simple_hook(pm: PluginManager) -> None:
    class Spec:
        @hookspec
        def simple(self, value: int) -> int:
            """A simple hook."""

    class Plugin:
        @hookimpl
        def simple(self, value: int) -> int:
            return value + 1

    pm.add_hookspecs(Spec)
    pm.register(Plugin(), name="simple-plugin")


def test_structured_trace_is_off_by_default(pm: PluginManager) -> None:
    _register_simple_hook(pm)
    assert pm.structured_tracer is None
    assert pm.hook.simple(value=1) == [2]


def test_start_stop_records_source_impls_and_call_end(pm: PluginManager) -> None:
    class Spec:
        @hookspec
        def trace_me(self, value: int) -> int:
            """Hook under trace."""

    class Alpha:
        @hookimpl
        def trace_me(self, value: int) -> int:
            return value + 1

    class Beta:
        @hookimpl
        def trace_me(self, value: int) -> int:
            return value + 2

    pm.add_hookspecs(Spec)
    pm.register(Alpha(), name="alpha")
    pm.register(Beta(), name="beta")

    tracer = pm.start_structured_trace()
    assert pm.structured_tracer is tracer
    assert tracer.enabled is True

    result = pm.hook.trace_me(value=10)
    assert result == [12, 11]

    starts = _events(tracer, TraceKind.CALL_START)
    ends = _events(tracer, TraceKind.CALL_END)
    assert len(starts) == 1
    assert len(ends) == 1
    start = starts[0]
    end = ends[0]

    assert start["hook_name"] == "trace_me"
    assert start["firstresult"] is False
    assert start["depth"] == 0
    assert start["parent_call_id"] is None
    assert start["trace_id"] == start["call_id"] == end["call_id"]
    assert start["arguments"] == {"value": "10"}
    assert start["argument_types"] == {"value": "int"}
    source = start["source"]
    assert source is not None
    assert source["file"].endswith("test_structured_trace.py")
    assert source["function"] == "test_start_stop_records_source_impls_and_call_end"
    assert isinstance(source["line"], int) and source["line"] > 0
    assert "test_structured_trace.py" in source["location"]

    impl_starts = _events(tracer, TraceKind.IMPL_START)
    assert [event["plugin_name"] for event in impl_starts] == ["beta", "alpha"]
    for event in impl_starts:
        assert event["impl_name"] == "trace_me"
        assert event["impl_qualname"].endswith("trace_me")
        assert event["impl_file"].endswith("test_structured_trace.py")
        assert isinstance(event["impl_line"], int) and event["impl_line"] > 0
        assert event["impl_kind"] == "plain"

    impl_results = _events(tracer, TraceKind.IMPL_RESULT)
    by_plugin = {event["plugin_name"]: event for event in impl_results}
    assert by_plugin["beta"]["value_repr"] == "12"
    assert by_plugin["alpha"]["value_repr"] == "11"
    assert by_plugin["beta"]["returned_none"] is False

    assert end["result_repr"] == "[12, 11]"
    assert end["exception_type"] is None
    assert isinstance(end["duration_ns"], int)

    tracer.stop()
    assert tracer.enabled is False
    assert pm.structured_tracer is None
    event_count = len(tracer.events)
    pm.hook.trace_me(value=10)
    assert len(tracer.events) == event_count


def test_enable_structured_tracing_undo_and_context_manager(
    pm: PluginManager,
) -> None:
    _register_simple_hook(pm)

    undo = pm.enable_structured_tracing()
    tracer = pm.structured_tracer
    assert tracer is not None
    pm.hook.simple(value=1)
    assert _events(tracer, TraceKind.CALL_START)
    undo()
    assert pm.structured_tracer is None
    count = len(tracer.events)
    pm.hook.simple(value=1)
    assert len(tracer.events) == count

    with pm.structured_trace() as context_tracer:
        assert isinstance(context_tracer, StructuredTracer)
        assert pm.structured_tracer is context_tracer
        pm.hook.simple(value=2)
        assert _events(context_tracer, TraceKind.CALL_START)
        assert len(context_tracer.events) == 4
    assert pm.structured_tracer is None
    assert len(tracer.events) == count


def test_standalone_tracer_is_global_fallback_for_direct_multicall() -> None:
    @hookimpl
    def direct_hook(x: int) -> int:
        return x + 1

    hook_opts = direct_hook.example_impl  # type: ignore[attr-defined]
    impl = HookImpl(None, "<temp>", direct_hook, hook_opts)

    with StructuredTracer() as tracer:
        assert tracer.enabled is True
        assert _multicall("direct_hook", [impl], {"x": 1}, False) == [2]
        starts = _events(tracer, TraceKind.CALL_START)
        assert len(starts) == 1
        assert starts[0]["hook_name"] == "direct_hook"
        assert _events(tracer, TraceKind.IMPL_RESULT)[0]["value_repr"] == "2"

    assert tracer.enabled is False
    assert _multicall("direct_hook", [impl], {"x": 1}, False) == [2]
    assert len(tracer.events) == 4  # start, impl start, impl result, call end


def test_firstresult_short_circuit_attributes_winner(pm: PluginManager) -> None:
    class Spec:
        @hookspec(firstresult=True)
        def qc(self, value: str) -> str:
            """First result hook."""

    class NonePlugin:
        @hookimpl
        def qc(self, value: str) -> None:
            return None

    class WinnerPlugin:
        @hookimpl(tryfirst=True)
        def qc(self, value: str) -> str:
            return f"win:{value}"

    class SkippedPlugin:
        @hookimpl
        def qc(self, value: str) -> str:
            return "skipped"

    pm.add_hookspecs(Spec)
    pm.register(NonePlugin(), name="none")
    pm.register(WinnerPlugin(), name="winner")
    pm.register(SkippedPlugin(), name="skipped")

    tracer = pm.start_structured_trace()
    assert pm.hook.qc(value="v") == "win:v"

    short_circuits = _events(tracer, TraceKind.SHORT_CIRCUIT)
    assert len(short_circuits) == 1
    sc = short_circuits[0]
    assert sc["winning_plugin_name"] == "winner"
    assert sc["winning_impl"] == "qc"
    assert sc["value_repr"] == "'win:v'"
    assert sc["remaining"] == 2

    started = {event["plugin_name"] for event in _events(tracer, TraceKind.IMPL_START)}
    assert started == {"winner"}
    assert _events(tracer, TraceKind.CALL_END)[0]["result_repr"] == "'win:v'"


def test_firstresult_none_result_keeps_chain_going(pm: PluginManager) -> None:
    class Spec:
        @hookspec(firstresult=True)
        def qc(self, value: str) -> str:
            """First result hook."""

    class WinnerPlugin:
        @hookimpl
        def qc(self, value: str) -> str:
            return f"win:{value}"

    class NonePlugin:
        @hookimpl
        def qc(self, value: str) -> None:
            return None

    pm.add_hookspecs(Spec)
    pm.register(WinnerPlugin(), name="winner")
    pm.register(NonePlugin(), name="none")

    tracer = pm.start_structured_trace()
    assert pm.hook.qc(value="v") == "win:v"

    results = {
        event["plugin_name"]: event for event in _events(tracer, TraceKind.IMPL_RESULT)
    }
    assert results["none"]["returned_none"] is True
    assert results["winner"]["value_repr"] == "'win:v'"
    sc = _events(tracer, TraceKind.SHORT_CIRCUIT)[0]
    assert sc["winning_plugin_name"] == "winner"
    assert sc["remaining"] == 0


def test_new_style_wrapper_value_change_is_recorded(pm: PluginManager) -> None:
    class Spec:
        @hookspec(firstresult=True)
        def wrap(self, value: int) -> int:
            """Wrapped hook."""

    class Core:
        @hookimpl
        def wrap(self, value: int) -> int:
            return value + 1

    class Doubler:
        @hookimpl(wrapper=True)
        def wrap(self, value: int):
            outcome = yield
            return outcome * 2

    pm.add_hookspecs(Spec)
    pm.register(Core(), name="core")
    pm.register(Doubler(), name="doubler")

    tracer = pm.start_structured_trace()
    assert pm.hook.wrap(value=4) == 10

    wrapper_events = _events(tracer, TraceKind.WRAPPER_RESULT)
    assert len(wrapper_events) == 1
    wrapped = wrapper_events[0]
    assert wrapped["plugin_name"] == "doubler"
    assert wrapped["wrapper_style"] == "wrapper"
    assert wrapped["changed"] is True
    assert wrapped["before_repr"] == "5"
    assert wrapped["after_repr"] == "10"
    assert _events(tracer, TraceKind.CALL_END)[0]["result_repr"] == "10"


def test_old_style_hookwrapper_force_result_is_recorded(
    pm: PluginManager,
) -> None:
    class Spec:
        @hookspec(firstresult=True)
        def wrap(self, value: int) -> int:
            """Wrapped hook."""

    class Core:
        @hookimpl
        def wrap(self, value: int) -> int:
            return value + 1

    class Forcer:
        @hookimpl(hookwrapper=True)
        def wrap(self, value: int):
            outcome = yield
            assert outcome.get_result() == 5
            outcome.force_result(0)

    pm.add_hookspecs(Spec)
    pm.register(Core(), name="core")
    pm.register(Forcer(), name="forcer")

    tracer = pm.start_structured_trace()
    assert pm.hook.wrap(value=4) == 0

    wrapper_events = _events(tracer, TraceKind.WRAPPER_RESULT)
    assert len(wrapper_events) == 1
    wrapped = wrapper_events[0]
    assert wrapped["plugin_name"] == "forcer"
    assert wrapped["wrapper_style"] == "old_wrapper"
    assert wrapped["changed"] is True
    assert wrapped["before_repr"] == "5"
    assert wrapped["after_repr"] == "0"


def test_unchanged_wrapper_is_marked_unchanged(pm: PluginManager) -> None:
    class Spec:
        @hookspec(firstresult=True)
        def wrap(self, value: str) -> str:
            """Wrapped hook."""

    class Core:
        @hookimpl
        def wrap(self, value: str) -> str:
            return value

    class PassThrough:
        @hookimpl(wrapper=True)
        def wrap(self, value: str):
            result = yield
            return result

    pm.add_hookspecs(Spec)
    pm.register(Core(), name="core")
    pm.register(PassThrough(), name="pass")

    tracer = pm.start_structured_trace()
    assert pm.hook.wrap(value="v") == "v"
    wrapped = _events(tracer, TraceKind.WRAPPER_RESULT)[0]
    assert wrapped["changed"] is False
    assert wrapped["before_repr"] == "'v'"
    assert wrapped["after_repr"] == "'v'"


class BrokenRepr:
    def __repr__(self) -> str:
        raise RuntimeError("repr is broken")


def test_broken_value_repr_does_not_break_call(pm: PluginManager) -> None:
    class Spec:
        @hookspec
        def broken_value(self) -> object:
            """Hook returning an unpresentable value."""

    class Plugin:
        @hookimpl
        def broken_value(self) -> BrokenRepr:
            return BrokenRepr()

    pm.add_hookspecs(Spec)
    pm.register(Plugin(), name="broken-repr")

    tracer = pm.start_structured_trace()
    result = pm.hook.broken_value()
    assert isinstance(result, list) and isinstance(result[0], BrokenRepr)
    end = _events(tracer, TraceKind.CALL_END)[0]
    assert "RuntimeError('repr is broken') raised in repr()" in end["result_repr"]


def test_failing_sink_cannot_change_business_result(pm: PluginManager) -> None:
    _register_simple_hook(pm)

    def broken_sink(event: TraceEvent) -> None:
        raise RuntimeError("sink broke on purpose")

    collected: list[TraceEvent] = []
    tracer = pm.start_structured_trace(broken_sink)
    tracer.add_sink(collected.append)

    assert pm.hook.simple(value=1) == [2]

    assert tracer.errors
    assert all(isinstance(error, RuntimeError) for error in tracer.errors)
    assert any("sink broke on purpose" in str(error) for error in tracer.errors)
    # The healthy sink still receives the full stream.
    assert _events(tracer, TraceKind.CALL_START)
    assert any(event["kind"] == TraceKind.CALL_START for event in collected)
    assert any(event["kind"] == TraceKind.CALL_END for event in collected)
    # The recorder itself kept the complete call trail.
    assert _events(tracer, TraceKind.CALL_END)
    error_events = _events(tracer, TraceKind.TRACE_ERROR)
    assert error_events
    assert all(event["error_type"] == "RuntimeError" for event in error_events)


def test_json_lines_sink_emits_serializable_events(pm: PluginManager) -> None:
    _register_simple_hook(pm)
    stream = io.StringIO()
    tracer = pm.start_structured_trace(JsonLinesSink(stream, flush=False))
    pm.hook.simple(value=3)
    tracer.stop()

    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert records
    assert {record["kind"] for record in records} >= {
        TraceKind.CALL_START,
        TraceKind.IMPL_START,
        TraceKind.CALL_END,
    }
    assert all("call_id" in record for record in records)


def test_recursive_firstresult_two_layers_are_distinguishable(
    pm: PluginManager,
) -> None:
    """The quality-control page value is computed by a base plugin and then
    rewritten by a tryfirst implementation that re-enters the same hook.
    The trace must attribute each layer's result to its own call span.
    """

    class QcSpec:
        @hookspec(firstresult=True)
        def qc_page_value(self, value: object) -> object:
            """Quality-control page value hook."""

    class BaseQcPlugin:
        @hookimpl
        def qc_page_value(self, value: object, depth: int = 0) -> str:
            return f"raw:{value}"

    class RecursiveQcPlugin:
        def __init__(self, manager: PluginManager) -> None:
            self.manager = manager

        @hookimpl(tryfirst=True)
        def qc_page_value(self, value: object, depth: int = 0) -> object:
            if depth == 0:
                inner = self.manager.hook.qc_page_value(value=value, depth=1)
                return f"QC({inner})"
            return None

    pm.add_hookspecs(QcSpec)
    pm.register(BaseQcPlugin(), name="qc-base")
    recursive = RecursiveQcPlugin(pm)
    pm.register(recursive, name="qc-recursive")

    tracer = pm.start_structured_trace()
    page_value = pm.hook.qc_page_value(value=42)
    assert page_value == "QC(raw:42)"

    call_starts = _events(tracer, TraceKind.CALL_START)
    call_ends = _events(tracer, TraceKind.CALL_END)
    assert len(call_starts) == 2
    assert len(call_ends) == 2
    outer, inner = call_starts
    assert outer["depth"] == 0
    assert outer["parent_call_id"] is None
    assert inner["depth"] == 1
    assert inner["parent_call_id"] == outer["call_id"]
    assert inner["trace_id"] == outer["trace_id"] == outer["call_id"]

    # The outer call was triggered by the test page code; the inner call's
    # source is the recursive implementation itself.
    assert outer["source"]["function"] == (
        "test_recursive_firstresult_two_layers_are_distinguishable"
    )
    assert inner["source"]["function"] == "qc_page_value"
    assert "qc_page_value(value=value, depth=1)" in inner["source"]["code"]

    short_circuits = _events(tracer, TraceKind.SHORT_CIRCUIT)
    assert len(short_circuits) == 2
    inner_sc = next(
        event for event in short_circuits if event["call_id"] == inner["call_id"]
    )
    outer_sc = next(
        event for event in short_circuits if event["call_id"] == outer["call_id"]
    )
    assert inner_sc["winning_plugin_name"] == "qc-base"
    assert inner_sc["value_repr"] == "'raw:42'"
    assert outer_sc["winning_plugin_name"] == "qc-recursive"
    assert outer_sc["value_repr"] == "'QC(raw:42)'"

    end_by_call = {event["call_id"]: event for event in call_ends}
    assert end_by_call[inner["call_id"]]["result_repr"] == "'raw:42'"
    assert end_by_call[outer["call_id"]]["result_repr"] == "'QC(raw:42)'"

    rendered = tracer.render()
    assert rendered.startswith("▶ [call-1] qc_page_value")
    assert "\n  ▶ [call-2] qc_page_value" in rendered
    assert "qc-base.qc_page_value" in rendered
    assert "qc-recursive.qc_page_value" in rendered
    assert "'raw:42'" in rendered
    assert "'QC(raw:42)'" in rendered
    assert "<- " in rendered and "in qc_page_value" in rendered

    json_buffer = io.StringIO()
    tracer.write_jsonl(json_buffer)
    json_records = [json.loads(line) for line in json_buffer.getvalue().splitlines()]
    assert any(
        record["kind"] == TraceKind.CALL_START and record["depth"] == 1
        for record in json_records
    )
    # Events are plain JSON-able mappings as well.
    json.dumps(tracer.events)


def test_structured_trace_composes_with_legacy_text_tracing(
    pm: PluginManager,
) -> None:
    _register_simple_hook(pm)
    text_output: list[str] = []
    pm.trace.root.setwriter(text_output.append)
    undo_text = pm.enable_tracing()
    tracer = pm.start_structured_trace()

    assert pm.hook.simple(value=5) == [6]

    assert any("simple" in line for line in text_output)
    assert _events(tracer, TraceKind.CALL_START)
    assert _events(tracer, TraceKind.CALL_END)

    tracer.stop()
    undo_text()


def test_impl_exception_is_recorded_and_still_propagates(pm: PluginManager) -> None:
    class Spec:
        @hookspec
        def boom(self) -> None:
            """Hook that raises."""

    class BrokenPlugin:
        @hookimpl
        def boom(self) -> None:
            raise ValueError("boom from plugin")

    pm.add_hookspecs(Spec)
    pm.register(BrokenPlugin(), name="broken")
    tracer = pm.start_structured_trace()

    with pytest.raises(ValueError, match="boom from plugin"):
        pm.hook.boom()

    errors = _events(tracer, TraceKind.IMPL_ERROR)
    assert len(errors) == 1
    assert errors[0]["plugin_name"] == "broken"
    assert errors[0]["phase"] == "call"
    assert errors[0]["error_type"] == "ValueError"
    assert "boom from plugin" in errors[0]["error_repr"]
    end = _events(tracer, TraceKind.CALL_END)[0]
    assert end["exception_type"] == "ValueError"
    assert "boom from plugin" in end["exception_repr"]
    assert tracer.errors == []
