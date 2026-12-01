"""Tests for the call-level Jinja render tracing feature."""

import jinja2
import pytest
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2 import StrictUndefined
from jinja2 import UndefinedError
from jinja2.tracing import TraceCollector
from jinja2.tracing import TraceEvent


def test_public_api_exported() -> None:
    assert jinja2.TraceCollector is TraceCollector
    assert jinja2.TraceEvent is TraceEvent
    assert hasattr(jinja2, "Tracer")


def test_attr_event_records_path_template_and_line() -> None:
    env = Environment(
        loader=DictLoader({"mail.html": "line one\n{{ email.fill_code }}\n"})
    )
    template = env.get_template("mail.html")
    tracer = TraceCollector()

    output = template.render(email={"fill_code": "FC-1"}, tracer=tracer)

    assert output == "line one\nFC-1"
    events = [
        event
        for event in tracer.events
        if event.kind == "attr" and event.path == "email.fill_code"
    ]
    assert len(events) == 1
    event = events[0]
    assert event.template == "mail.html"
    assert event.lineno == 2
    assert event.status == "ok"
    assert event.segment == "fill_code"
    assert event.value_type == "str"
    assert event.value_repr == "'FC-1'"


def test_name_and_item_paths() -> None:
    env = Environment(
        loader=DictLoader({"t.html": "{{ user['name'] }} {{ items[0] }}"})
    )
    tracer = TraceCollector()

    output = env.get_template("t.html").render(
        user={"name": "Alice"}, items=[1], tracer=tracer
    )

    assert output == "Alice 1"
    assert "user['name']" in tracer.paths()
    assert "items[0]" in tracer.paths()
    item_event = next(event for event in tracer.events if event.path == "items[0]")
    assert item_event.kind == "item"
    assert item_event.value_repr == "1"


def test_traced_output_matches_untraced_and_contains_no_trace_data() -> None:
    env = Environment()
    template = env.from_string(
        "{% for item in items %}{{ item.name }}{% endfor %}"
        "|{{ email.fill_code | default('D') }}"
    )
    data = {"items": [{"name": "a"}, {"name": "b"}], "email": {}}

    plain = template.render(**data)
    tracer = TraceCollector()
    traced = template.render(tracer=tracer, **data)

    assert traced == plain == "ab|D"
    assert "TraceEvent" not in traced
    assert "email.fill_code" not in traced
    assert len(tracer.events) > 0
    assert "Jinja access trace" in tracer.format_report()


def test_include_events_carry_included_template_location() -> None:
    env = Environment(
        loader=DictLoader(
            {
                "main.html": "MAIN {{ email.code }}\n{% include 'part.html' %}\n",
                "part.html": "PART {{ part.title }}",
            }
        )
    )
    tracer = TraceCollector()

    output = env.get_template("main.html").render(
        email={"code": "C1"}, part={"title": "T"}, tracer=tracer
    )

    assert "MAIN C1" in output
    assert "PART T" in output
    part_events = tracer.for_template("part.html")
    assert any(
        event.path == "part.title" and event.lineno == 1 for event in part_events
    )
    main_events = tracer.for_template("main.html")
    assert any(
        event.path == "email.code" and event.lineno == 1 for event in main_events
    )


def test_macro_events_use_defining_template_line() -> None:
    source = (
        "{% macro badge(user) %}\n{{ user.name }}\n{% endmacro %}\n{{ badge(writer) }}"
    )
    env = Environment(loader=DictLoader({"m.html": source}))
    tracer = TraceCollector()

    output = env.get_template("m.html").render(writer={"name": "Ada"}, tracer=tracer)

    assert output.strip() == "Ada"
    events = [event for event in tracer.events if event.path == "user.name"]
    assert len(events) == 1
    assert events[0].template == "m.html"
    assert events[0].lineno == 2
    assert events[0].value_repr == "'Ada'"


def test_imported_macro_traced_in_its_defining_template() -> None:
    env = Environment(
        loader=DictLoader(
            {
                "macros.html": "{% macro label(item) %}{{ item.text }}{% endmacro %}",
                "main.html": "{% import 'macros.html' as m %}{{ m.label(payload) }}",
            }
        )
    )
    tracer = TraceCollector()

    output = env.get_template("main.html").render(
        payload={"text": "hello"}, tracer=tracer
    )

    assert output == "hello"
    events = [event for event in tracer.events if event.path == "item.text"]
    assert len(events) == 1
    assert events[0].template == "macros.html"
    assert events[0].lineno == 1
    assert events[0].value_repr == "'hello'"


def test_cached_imported_macro_tracer_does_not_leak_between_calls() -> None:
    env = Environment(
        loader=DictLoader(
            {
                "macros.html": "{% macro label(item) %}{{ item.text }}{% endmacro %}",
                "main.html": "{% import 'macros.html' as m %}{{ m.label(payload) }}",
            }
        )
    )
    template = env.get_template("main.html")

    first = TraceCollector()
    assert template.render(payload={"text": "first"}, tracer=first) == "first"
    assert any(
        event.path == "item.text" and event.value_repr == "'first'"
        for event in first.events
    )
    events_after_first = len(first.events)

    # An untraced re-render reuses the cached imported module and its
    # macro closure; it must not append to the previous collector.
    assert template.render(payload={"text": "second"}) == "second"
    assert len(first.events) == events_after_first

    second = TraceCollector()
    assert template.render(payload={"text": "third"}, tracer=second) == "third"
    assert any(event.value_repr == "'third'" for event in second.events)
    assert not any(event.value_repr == "'third'" for event in first.events)


def test_loop_variables_record_each_iteration() -> None:
    env = Environment()
    template = env.from_string(
        "{% for item in items %}{{ loop.index }}:{{ item.name }};{% endfor %}"
    )
    tracer = TraceCollector()

    output = template.render(items=[{"name": "a"}, {"name": "b"}], tracer=tracer)

    assert output == "1:a;2:b;"
    names = [
        event
        for event in tracer.events
        if event.kind == "attr" and event.path == "item.name"
    ]
    assert [event.value_repr for event in names] == ["'a'", "'b'"]
    indexes = [event for event in tracer.events if event.path == "loop.index"]
    assert [event.value_repr for event in indexes] == ["1", "2"]


def test_default_filter_records_handling_of_missing_field() -> None:
    env = Environment(
        loader=DictLoader(
            {"mail.html": "{{ email.fill_code | default('NO_FILL_CODE') }}"}
        )
    )
    tracer = TraceCollector()

    output = env.get_template("mail.html").render(email={}, tracer=tracer)

    assert output == "NO_FILL_CODE"
    access = next(
        event
        for event in tracer.events
        if event.kind == "attr" and event.path == "email.fill_code"
    )
    assert access.status == "undefined"
    assert access.detail is not None and "fill_code" in access.detail
    decision = next(
        event
        for event in tracer.events
        if event.kind == "default" and event.path == "email.fill_code"
    )
    assert decision.status == "applied"
    assert decision.parent_seq == access.seq
    assert decision.template == "mail.html"
    assert decision.lineno == access.lineno
    assert "NO_FILL_CODE" in (decision.detail or "")


def test_boolean_short_circuit_skips_unevaluated_access() -> None:
    env = Environment(
        loader=DictLoader(
            {
                "sc.html": (
                    "{{ false_flag and email.secret }}\n"
                    "{{ true_flag or email.secret }}\n"
                    "{{ false_flag or email.secret | default('OK') }}\n"
                )
            }
        )
    )
    tracer = TraceCollector()

    output = env.get_template("sc.html").render(
        false_flag=False, true_flag=True, email={}, tracer=tracer
    )

    assert output == "False\nTrue\nOK"
    secret = [
        event
        for event in tracer.events
        if event.path == "email.secret" and event.kind == "attr"
    ]
    assert [event.lineno for event in secret] == [3]
    assert secret[0].status == "undefined"
    assert any(
        event.kind == "default"
        and event.path == "email.secret"
        and event.status == "applied"
        for event in tracer.events
    )


def test_strict_undefined_keeps_original_exception_and_last_event() -> None:
    env = Environment(
        undefined=StrictUndefined,
        loader=DictLoader({"mail.html": "before\n{{ email.fill_code }}\nafter"}),
    )
    template = env.get_template("mail.html")
    data = {"email": {"to": "someone@example.com"}}

    with pytest.raises(UndefinedError) as plain:
        template.render(**data)
    plain_message = str(plain.value)

    tracer = TraceCollector()
    with pytest.raises(UndefinedError) as traced:
        template.render(tracer=tracer, **data)

    assert str(traced.value) == plain_message
    assert "fill_code" in str(traced.value)
    last = tracer.events[-1]
    assert last.kind == "attr"
    assert last.path == "email.fill_code"
    assert last.status == "undefined"


def test_strict_undefined_missing_root_records_error_event_and_raises() -> None:
    env = Environment(undefined=StrictUndefined)
    template = env.from_string("{{ missing_email.fill_code }}")
    tracer = TraceCollector()

    with pytest.raises(UndefinedError, match="missing_email"):
        template.render(tracer=tracer)

    errors = [event for event in tracer.events if event.status == "error"]
    assert errors
    assert errors[-1].kind == "attr"
    assert errors[-1].path == "missing_email.fill_code"
    assert "UndefinedError" in (errors[-1].detail or "")


def test_call_level_isolation_and_callable_sink() -> None:
    env = Environment()
    template = env.from_string("{{ a.b }}")

    callable_events: list[TraceEvent] = []
    assert template.render(a={"b": 1}, tracer=callable_events.append) == "1"
    assert any(event.path == "a.b" for event in callable_events)

    first = TraceCollector()
    second = TraceCollector()
    template.render(a={"b": "one"}, tracer=first)
    template.render(a={"b": "two"}, tracer=second)

    assert any(event.value_repr == "'one'" for event in first.events)
    assert any(event.value_repr == "'two'" for event in second.events)
    assert not any(event.value_repr == "'two'" for event in first.events)


def test_generate_and_stream_accept_tracer() -> None:
    env = Environment()
    template = env.from_string("{{ a.b }}")

    collector = TraceCollector()
    chunks = list(template.generate(a={"b": "gen"}, tracer=collector))
    assert "".join(chunks) == "gen"
    assert any(event.path == "a.b" for event in collector.events)

    stream_collector = TraceCollector()
    streamed = "".join(template.stream(a={"b": "stream"}, tracer=stream_collector))
    assert streamed == "stream"
    assert any(event.path == "a.b" for event in stream_collector.events)


async def _async_traced_render() -> None:
    env = Environment(enable_async=True)
    template = env.from_string("{% for item in items %}{{ item.name }}{% endfor %}")
    collector = TraceCollector()

    output = await template.render_async(
        items=[{"name": "async-value"}], tracer=collector
    )

    assert output == "async-value"
    assert any(
        event.path == "item.name" and event.value_repr == "'async-value'"
        for event in collector.events
    )


def test_async_traced_render(run_async_fn) -> None:
    run_async_fn(_async_traced_render)
