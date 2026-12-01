"""Tests for explicitly marked, recomputable fragments.

The scenario mirrors the factory notification use case: a list renders two
items under the same block name with caller supplied stable identities;
changing one item field produces a single new fragment, while changing the
outer variable behind a macro default invalidates every fragment that uses
the macro.
"""

from __future__ import annotations

import jinja2
import pytest
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2 import FragmentTracker
from jinja2.fragment import FragmentTracker as SingularAliasTracker
from jinja2.fragments import FragmentExtension
from jinja2.fragments import FragmentId
from jinja2.recompute import RecomputeTracker
from jinja2.runtime import LoopContext
from jinja2.sandbox import SandboxedEnvironment

NOTICE_TEMPLATE = """\
{% macro badge(level, label=badge_label) %}
<span class="badge badge-{{ level }}">{{ label }}</span>
{% endmacro %}
<h1>{{ title }}</h1>
{% for item in items %}
{% fragment name="notice-row" key=item.id %}
<article class="notice" data-id="{{ item.id }}">
  <h2>{{ item.title }}</h2>
  <p>{{ item.body }}</p>
  {{ badge(item.kind) }}
  {{ mark_render(item.id) }}
</article>
{% endfragment %}
{% endfor %}
"""


def make_env(**kwargs):
    options = {"extensions": [FragmentExtension]}
    options.update(kwargs)
    return Environment(**options)


def notification_context(render_calls):
    def mark_render(item_id):
        render_calls.append(item_id)
        return ""

    return {
        "title": "厂内通知",
        "badge_label": "紧急",
        "mark_render": mark_render,
        "items": [
            {
                "id": 1,
                "title": "设备检修",
                "body": "周五停机检修",
                "kind": "warning",
            },
            {
                "id": 2,
                "title": "消防演练",
                "body": "周三下午演练",
                "kind": "info",
            },
        ],
    }


def dependency_paths(record):
    return [dependency.path for dependency in record.dependencies]


class TestNotificationScenario:
    def test_capture_records_two_fragments_sharing_block_name(self):
        template = make_env().from_string(NOTICE_TEMPLATE)
        calls = []
        tracker = FragmentTracker()
        output = tracker.capture(template, notification_context(calls))

        assert calls == [1, 2]
        assert set(tracker.records) == {
            FragmentId("notice-row", 1),
            FragmentId("notice-row", 2),
        }
        first = tracker.get("notice-row", 1)
        second = tracker.get("notice-row", 2)
        assert first is not None and second is not None
        assert first.order == 1
        assert second.order == 2
        assert "设备检修" in first.content
        assert "消防演练" in second.content
        assert output.count("<article") == 2

        # The macro default reads the outer badge_label variable; the real
        # dependency must be captured through the macro call for both rows.
        assert any(
            path and path[0] == ("name", "badge_label")
            for path in dependency_paths(first)
        )
        assert any(
            path and path[0] == ("name", "badge_label")
            for path in dependency_paths(second)
        )

    def test_changing_one_item_field_generates_one_fragment(self):
        template = make_env().from_string(NOTICE_TEMPLATE)
        calls = []
        context = notification_context(calls)
        tracker = FragmentTracker()
        tracker.capture(template, context)
        calls.clear()

        context["items"][0]["title"] = "设备大修通知"
        context["items"][0]["body"] = "周五全天停机大修"
        updates = tracker.refresh(context)

        assert len(updates) == 1
        update = updates[0]
        assert update.identity == FragmentId("notice-row", 1)
        assert update.key == 1
        assert update.order == 1
        assert update.reason == "changed"
        assert "设备大修通知" in update.content
        assert "设备检修" not in update.content

        # The unchanged row body must not be executed again.
        assert calls == [1]
        assert "消防演练" in tracker.get("notice-row", 2).content

        assert updates.order == [FragmentId("notice-row", 1)]
        assert updates.document_order == [
            FragmentId("notice-row", 1),
            FragmentId("notice-row", 2),
        ]
        assert "设备大修通知" in updates.output
        assert "消防演练" in updates.output

    def test_changing_macro_default_affects_both_fragments_in_order(self):
        template = make_env().from_string(NOTICE_TEMPLATE)
        calls = []
        context = notification_context(calls)
        tracker = FragmentTracker()
        tracker.capture(template, context)

        context["items"][0]["title"] = "设备大修通知"
        tracker.refresh(context)
        calls.clear()

        context["badge_label"] = "特急"
        updates = tracker.refresh(context)

        assert [update.key for update in updates] == [1, 2]
        assert [update.order for update in updates] == [1, 2]
        assert calls == [1, 2]
        for update in updates:
            assert "特急" in update.content
            assert "紧急" not in update.content
        assert updates.output.count("特急") == 2
        assert updates.output.count("紧急") == 0

    def test_refresh_without_changes_returns_no_updates(self):
        template = make_env().from_string(NOTICE_TEMPLATE)
        context = notification_context([])
        tracker = FragmentTracker()
        first_output = tracker.capture(template, context)

        updates = tracker.refresh(dict(context))

        assert len(updates) == 0
        assert updates.output == first_output


class TestDependencyScopes:
    def test_fresh_context_objects_still_scope_to_one_item(self):
        template = make_env().from_string(
            "{% for item in items %}"
            "{% fragment name='row' key=item.id %}"
            "[{{ item.id }}:{{ item.name }}]"
            "{% endfragment %}{% endfor %}"
        )
        tracker = FragmentTracker()
        tracker.capture(
            template,
            {"items": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]},
        )

        updates = tracker.refresh(
            {"items": [{"id": 1, "name": "a2"}, {"id": 2, "name": "b"}]}
        )

        assert len(updates) == 1
        assert updates[0].key == 1
        assert "a2" in updates[0].content

    def test_outer_variable_referenced_directly_by_macro_is_dependency(self):
        template = make_env().from_string(
            "{% macro card(item) %}<span>{{ prefix }}-{{ item.name }}</span>"
            "{% endmacro %}"
            "{% for item in items %}"
            "{% fragment name='card' key=item.id %}{{ card(item) }}"
            "{% endfragment %}{% endfor %}"
        )
        tracker = FragmentTracker()
        tracker.capture(
            template,
            {"prefix": "P", "items": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]},
        )

        updates = tracker.refresh(
            {"prefix": "Q", "items": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]}
        )

        assert [update.key for update in updates] == [1, 2]
        assert "Q-a" in updates[0].content
        assert "Q-b" in updates[1].content

    def test_dynamic_include_name_switch_recomputes_whole_fragment(self):
        env = Environment(
            extensions=[FragmentExtension],
            loader=DictLoader(
                {
                    "a.html": "A-{{ note }}",
                    "b.html": "B-{{ note }}",
                    "main.html": (
                        "{% for row in rows %}"
                        "{% fragment name='cell' key=row.id %}"
                        "{% include row.tpl %}"
                        "{% endfragment %}{% endfor %}"
                    ),
                }
            ),
        )
        template = env.get_template("main.html")
        context = {"note": "n", "rows": [{"id": 1, "tpl": "a.html"}]}
        tracker = FragmentTracker()
        tracker.capture(template, context)
        assert "A-n" in tracker.get("cell", 1).content

        assert tracker.refresh(context) == []

        context["rows"][0]["tpl"] = "b.html"
        updates = tracker.refresh(context)
        assert len(updates) == 1
        assert updates[0].key == 1
        assert "B-n" in updates[0].content
        assert "A-" not in updates[0].content

    def test_dynamic_include_root_name_switch(self):
        env = Environment(
            extensions=[FragmentExtension],
            loader=DictLoader({"one.html": "ONE", "two.html": "TWO"}),
        )
        template = env.from_string(
            "{% fragment name='inc' key=1 %}{% include tpl_name %}{% endfragment %}"
        )
        tracker = FragmentTracker()
        tracker.capture(template, {"tpl_name": "one.html"})

        updates = tracker.refresh({"tpl_name": "two.html"})
        assert len(updates) == 1
        assert updates[0].content == "TWO"

    def test_change_outside_fragments_updates_full_output_only(self):
        template = make_env().from_string(
            "<h>{{ title }}</h>"
            "{% for it in items %}"
            "{% fragment name='r' key=it.id %}{{ it.name }}{% endfragment %}"
            "{% endfor %}"
        )
        tracker = FragmentTracker()
        tracker.capture(template, {"title": "T1", "items": [{"id": 1, "name": "n1"}]})

        updates = tracker.refresh({"title": "T2", "items": [{"id": 1, "name": "n1"}]})

        assert len(updates) == 0
        assert "<h>T2</h>" in updates.output
        assert "T1" not in updates.output


class TestMarkerCompatibility:
    def test_tag_is_available_by_default_and_transparent(self):
        env = Environment()
        template = env.from_string(
            "before{% fragment name='x' key=1 %}Hi {{ who }}{% endfragment %}after"
        )
        assert template.render(who="世界") == "beforeHi 世界after"
        assert "".join(template.generate(who="世界")) == "beforeHi 世界after"

    def test_explicit_extension_import_path(self):
        env = Environment(extensions=["jinja2.fragments.FragmentExtension"])
        template = env.from_string(
            "{% fragment name='x' key=1 %}{{ v }}{% endfragment %}"
        )
        assert template.render(v=1) == "1"

    def test_recompute_tag_and_alias_api(self):
        template = make_env().from_string(
            "{% recompute block='r' id=7 %}{{ v }}{% endrecompute %}"
        )
        tracker = RecomputeTracker()
        tracker.capture(template, {"v": "a"})
        assert list(tracker.records) == [FragmentId("r", 7)]

        updates = tracker.recompute({"v": "b"})
        assert len(updates) == 1
        assert updates[0].content == "b"
        assert SingularAliasTracker is FragmentTracker
        assert jinja2.FragmentTracker is FragmentTracker

    def test_positional_header_arguments(self):
        template = make_env().from_string(
            "{% fragment 'row', item.id %}{{ item.name }}{% endfragment %}"
        )
        tracker = FragmentTracker()
        tracker.capture(template, {"item": {"id": 9, "name": "n"}})
        assert list(tracker.records) == [FragmentId("row", 9)]

    def test_tracker_method_aliases(self):
        tracker = FragmentTracker()
        template = make_env().from_string(
            "{% fragment name='r' key=1 %}{{ v }}{% endfragment %}"
        )
        tracker.capture(template, {"v": 1})

        for method in (tracker.update, tracker.recompute, tracker.diff, tracker.plan):
            assert len(method({"v": 1})) == 0

        updates = tracker.update({"v": 2})
        assert len(updates) == 1
        assert updates[0].content == "2"

    def test_refresh_before_capture_raises(self):
        with pytest.raises(RuntimeError):
            FragmentTracker().refresh({})

    def test_async_environment_transparent_and_tracked(self):
        env = Environment(enable_async=True)
        template = env.from_string(
            "{% fragment name='x' key=1 %}{{ v }}{% endfragment %}"
        )
        # Template.render drives render_async via asyncio.run.
        assert template.render(v="ok") == "ok"

        tracker = FragmentTracker()
        tracker.capture(template, {"v": "a"})
        updates = tracker.refresh({"v": "b"})
        assert len(updates) == 1
        assert updates[0].content == "b"

    def test_sandboxed_environment_supports_tracking(self):
        env = SandboxedEnvironment()
        template = env.from_string(
            "{% for item in items %}"
            "{% fragment name='r' key=item.id %}{{ item.name }}{% endfragment %}"
            "{% endfor %}"
        )
        tracker = FragmentTracker()
        tracker.capture(
            template, {"items": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]}
        )
        updates = tracker.refresh(
            {"items": [{"id": 1, "name": "a2"}, {"id": 2, "name": "b"}]}
        )
        assert len(updates) == 1
        assert updates[0].content == "a2"

    def test_instrumentation_is_restored_after_tracking(self):
        env = Environment()
        template = env.from_string(
            "{% for item in items %}"
            "{% fragment name='r' key=item.id %}{{ item.name }}{% endfragment %}"
            "{% endfor %}"
        )
        tracker = FragmentTracker()
        tracker.capture(template, {"items": [{"id": 1, "name": "a"}]})
        tracker.refresh({"items": [{"id": 1, "name": "a2"}]})

        assert "getattr" not in env.__dict__
        assert "getitem" not in env.__dict__
        assert "context_class" not in env.__dict__
        assert template.root_render_func.__globals__["LoopContext"] is LoopContext
        assert template.render(items=[{"id": 1, "name": "plain"}]) == "plain"
