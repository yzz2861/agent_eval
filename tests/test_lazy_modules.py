import asyncio

import pytest
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2.exceptions import UndefinedError
from jinja2.lazy import AsyncLazyTemplateModule
from jinja2.lazy import LazyTemplateModule
from jinja2.utils import pass_context

LIB_V1 = """\
{% macro used_macro() %}used:{{ report_id }}|{{ "macro-body" |
record("used-macro") }}{% endmacro %}
{% macro unused_macro() %}{{ "unused-macro-body" |
record("unused-macro") }}{% endmacro %}
{% set used_value = report_id | record("used-value") %}
{% set unused_value = report_id | record("unused-value") %}
{{ report_id | record("unused-output") }}
"""

LIB_V2 = """\
{% macro used_macro() %}used-v2:{{ report_id }}|{{ "macro-body" |
record("used-macro-v2") }}{% endmacro %}
{% macro unused_macro() %}{{ "unused-macro-body" |
record("unused-macro-v2") }}{% endmacro %}
{% set used_value = report_id | record("used-value-v2") %}
{% set unused_value = report_id | record("unused-value-v2") %}
{{ report_id | record("unused-output-v2") }}
"""

PAGE_FROM = (
    '{% from "lib.html" import used_value, used_macro %}'
    "{{ used_value }}/{{ used_macro() }}"
)
PAGE_IMPORT = '{% import "lib.html" as lib %}{{ lib.used_macro() }}'


def make_recording_environment(templates, calls):
    @pass_context
    def record(context, value, label):
        calls.append((context.environment.globals["generation"], label))
        return value

    env = Environment(loader=DictLoader(templates), lazy_modules=True)
    env.filters["record"] = record
    env.globals["report_id"] = "cold-1"
    env.globals["generation"] = 1
    return env


def test_two_importers_counts_and_reload_use_new_generation():
    calls = []
    templates = {
        "lib.html": LIB_V1,
        "page_from.html": PAGE_FROM,
        "page_import.html": PAGE_IMPORT,
    }
    env = make_recording_environment(templates, calls)

    lib = env.get_template("lib.html")
    page_from = env.get_template("page_from.html")
    page_import = env.get_template("page_import.html")

    assert lib.lazy_exports == (
        "unused_macro",
        "unused_value",
        "used_macro",
        "used_value",
    )
    assert calls == []

    assert page_from.render() == "cold-1/used:cold-1|macro-body"
    assert calls == [(1, "used-value"), (1, "used-macro")]

    first_module = lib._module
    assert isinstance(first_module, LazyTemplateModule)

    assert page_import.render() == "used:cold-1|macro-body"
    assert calls == [
        (1, "used-value"),
        (1, "used-macro"),
        (1, "used-macro"),
    ]
    assert lib._module is first_module
    assert all(label.startswith("used") for _, label in calls)

    templates["lib.html"] = LIB_V2
    env.globals["report_id"] = "cold-2"
    env.globals["generation"] = 2

    reloaded_lib = env.get_template("lib.html")
    assert reloaded_lib is not lib
    assert reloaded_lib._module is None

    assert page_from.render() == "cold-2/used-v2:cold-2|macro-body"
    assert page_import.render() == "used-v2:cold-2|macro-body"

    second_module = reloaded_lib._module
    assert isinstance(second_module, LazyTemplateModule)
    assert second_module is not first_module
    assert second_module._template is reloaded_lib
    assert first_module._template is lib
    assert env.get_template("lib.html") is reloaded_lib

    assert calls == [
        (1, "used-value"),
        (1, "used-macro"),
        (1, "used-macro"),
        (2, "used-value-v2"),
        (2, "used-macro-v2"),
        (2, "used-macro-v2"),
    ]

    generation_one = [label for generation, label in calls if generation == 1]
    generation_two = [label for generation, label in calls if generation == 2]
    assert generation_one.count("used-value") == 1
    assert generation_one.count("used-macro") == 2
    assert not [label for label in generation_one if label.startswith("unused")]
    assert generation_two.count("used-value-v2") == 1
    assert generation_two.count("used-macro-v2") == 2
    assert not [label for label in generation_two if label.startswith("unused")]


def test_lazy_exports_are_visible_before_value_materialization():
    calls = []

    @pass_context
    def record(context, value, label):
        calls.append(label)
        return value

    source = (
        '{% set used_value = value | record("value") %}'
        '{% macro used_macro() %}{{ value | record("macro") }}{% endmacro %}'
        '{% set unused_value = value | record("unused") %}'
    )
    env = Environment(loader=DictLoader({"lib.html": source}), lazy_modules=True)
    env.filters["record"] = record
    env.globals["value"] = "ready"

    template = env.get_template("lib.html")
    module = template.module

    assert isinstance(module, LazyTemplateModule)
    assert module.exports == ("unused_value", "used_macro", "used_value")
    assert "used_value" in dir(module)
    assert calls == []

    assert module.used_value == "ready"
    assert calls == ["value"]
    assert module.used_value == "ready"
    assert calls == ["value"]

    assert module.used_macro.name == "used_macro"
    assert calls == ["value"]
    assert module.used_macro() == "ready"
    assert calls == ["value", "macro"]

    assert module.unused_value == "ready"
    assert calls == ["value", "macro", "unused"]


def test_lazy_from_import_missing_name_raises_at_call():
    env = Environment(
        loader=DictLoader({"lib.html": "{% macro present() %}ok{% endmacro %}"}),
        lazy_modules=True,
    )
    template = env.from_string('{% from "lib.html" import missing %}{{ missing() }}')

    with pytest.raises(UndefinedError, match="does not export"):
        template.render()


def test_lazy_context_import_uses_current_context():
    calls = []

    @pass_context
    def record(context, value, label):
        calls.append((label, value))
        return value

    lib_source = (
        "{% macro who() %}{{ user }}/{{ shared }}{% endmacro %}"
        '{% set greeting = user | record("greeting") %}'
    )
    env = Environment(loader=DictLoader({"lib.html": lib_source}), lazy_modules=True)
    env.filters["record"] = record
    env.globals["shared"] = "global"

    with_context = env.from_string(
        '{% import "lib.html" as lib with context %}{{ lib.who() }}|{{ lib.greeting }}'
    )
    without_context = env.from_string(
        '{% import "lib.html" as lib without context %}'
        "{{ lib.who() }}|{{ lib.greeting }}"
    )

    assert with_context.render(user="Ada") == "Ada/global|Ada"
    assert calls == [("greeting", "Ada")]

    calls.clear()
    assert without_context.render(user="Ada") == "/global|"
    assert calls[0][0] == "greeting"


def test_lazy_inheritance_defers_parent_root_execution():
    calls = []

    @pass_context
    def record(context, value, label):
        calls.append(label)
        return value

    templates = {
        "base.html": (
            "{% macro base_macro() %}base-macro {{ marker }}{% endmacro %}"
            "{% block content %}base-block {{ marker }}{% endblock %}"
            '{{ "base-top" | record("base-top") }}'
        ),
        "child.html": (
            '{% extends "base.html" %}'
            "{% macro child_macro() %}child-macro {{ marker }}{% endmacro %}"
            "{% block content %}child-content {{ super() }}{% endblock %}"
            '{{ "child-top" | record("child-top") }}'
        ),
    }
    env = Environment(loader=DictLoader(templates), lazy_modules=True)
    env.filters["record"] = record
    env.globals["marker"] = "M"

    child = env.get_template("child.html")
    module = child.module

    assert child.lazy_exports == ("child_macro",)
    assert module.child_macro() == "child-macro M"
    assert calls == []

    rendered_module = str(module)
    assert "child-content base-block M" in rendered_module
    assert "base-top" in rendered_module
    assert calls == ["base-top"]


def test_lazy_async_imports_share_materialized_exports():
    calls = []

    @pass_context
    def record(context, value, label):
        calls.append(label)
        return value

    lib_source = """\
{% set used_value = report_id | record("used-value") %}
{% macro used_macro() %}{{ report_id | record("used-macro") }}{% endmacro %}
{% macro unused_macro() %}{{ report_id | record("unused-macro") }}{% endmacro %}
{% set unused_value = report_id | record("unused-value") %}
"""
    templates = {
        "lib.html": lib_source,
        "from_page.html": (
            '{% from "lib.html" import used_value, used_macro %}'
            "{{ used_value }}/{{ used_macro() }}"
        ),
        "import_page.html": '{% import "lib.html" as lib %}{{ lib.used_macro() }}',
    }
    env = Environment(
        loader=DictLoader(templates), enable_async=True, lazy_modules=True
    )
    env.filters["record"] = record
    env.globals["report_id"] = "async"

    async def scenario():
        from_page = env.get_template("from_page.html")
        import_page = env.get_template("import_page.html")
        lib = env.get_template("lib.html")

        assert await from_page.render_async() == "async/async"
        assert calls == ["used-value", "used-macro"]

        assert await import_page.render_async() == "async"
        assert calls == ["used-value", "used-macro", "used-macro"]

        module = lib._module
        assert isinstance(module, AsyncLazyTemplateModule)
        body = await module._jinja_body_stream()
        assert "".join(body)
        assert "unused-value" in calls

    asyncio.run(scenario())
