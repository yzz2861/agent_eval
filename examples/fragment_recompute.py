"""Demonstrate explicitly marked recomputable fragments.

Run from the repository root with the source tree on PYTHONPATH::

    PYTHONPATH=src python examples/fragment_recompute.py

The script mirrors the factory-notification refresh scenario.  Two list
items use the same 'notice-row' block name with caller supplied stable
'id' keys.  Changing one item field recomputes only that fragment; then
changing the outer variable behind the macro default invalidates both rows
because the macro references that outer variable.
"""

from __future__ import annotations

from jinja2 import Environment
from jinja2.fragments import FragmentTracker

TEMPLATE = """\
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


def build_context(render_calls: list[int]) -> dict:
    def mark_render(item_id: int) -> str:
        # Side effect used to prove which fragment bodies actually run.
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


def main() -> None:
    environment = Environment()
    template = environment.from_string(TEMPLATE)
    render_calls: list[int] = []
    context = build_context(render_calls)

    tracker = FragmentTracker()
    tracker.capture(template, context)
    print("captured fragments:")
    for fragment_id, record in tracker.records.items():
        print(
            f"  - name={fragment_id.name!r} key={fragment_id.key!r} "
            f"order={record.order} dependencies={len(record.dependencies)}"
        )
    print("initial fragment body renders:", render_calls)

    # Refresh 1: only the first item's form fields change.
    context["items"][0]["title"] = "设备大修通知"
    context["items"][0]["body"] = "周五全天停机大修"
    render_calls.clear()
    updates = tracker.refresh(context)
    print("\nafter changing item 1 fields:")
    print("  new fragments:", [(u.name, u.key, u.order) for u in updates])
    print("  fragment body renders during refresh:", render_calls)
    print("  updated row:", " ".join(updates[0].content.split()))

    # Refresh 2: the outer variable feeding the macro default changes.
    context["badge_label"] = "特急"
    render_calls.clear()
    updates = tracker.refresh(context)
    print("\nafter changing the macro default outer variable:")
    print("  new fragments:", [(u.name, u.key, u.order) for u in updates])
    print("  fragment body renders during refresh:", render_calls)
    for update in updates:
        print(f"  row {update.key} label present:", "特急" in update.content)

    print("\nfinal full notification:\n")
    print(updates.output)


if __name__ == "__main__":
    main()
