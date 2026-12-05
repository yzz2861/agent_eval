#!/usr/bin/env python3
"""Async stratigraphic-report demonstration for explicit fragment caching.

Run with the repository virtualenv or after setting ``PYTHONPATH=src``::

    .venv/bin/python examples/fragment_cache_report.py

The scenario renders one async Jinja environment through four phases:

1. First request data A: every declared fragment is computed.
2. Request data B changes: request-dependent blocks recompute, fixed blocks hit.
3. Request data C changes again: the same invalidation boundary is repeated.
4. One coordinated template revision changes ``layout.html`` and the dynamic
   include ``today_detail.html``: only blocks depending on those artifacts
   recompute.

The final assertions also prove that an undeclared side-effecting filter is
invoked on every render because its fragment bypasses the cache.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from jinja2 import DictLoader  # noqa: E402
from jinja2 import Environment  # noqa: E402
from jinja2.fragment_cache import CacheDecision  # noqa: E402
from jinja2.fragment_cache import FragmentCache  # noqa: E402
from jinja2.fragment_cache import FragmentCacheExtension  # noqa: E402

fixed_layer_calls = 0
fossil_filter_calls = 0
audit_filter_calls = 0


def load_fixed_layers() -> list[dict[str, str]]:
    """Simulate an expensive, stable stratigraphic catalog lookup."""
    global fixed_layer_calls
    fixed_layer_calls += 1
    return [
        {
            "code": "Q",
            "name": "第四系松散层",
            "thickness": "0–18 m",
            "lithology": "粉质黏土、砂砾石",
        },
        {
            "code": "K1",
            "name": "下白垩统段",
            "thickness": "120–260 m",
            "lithology": "砂岩与泥岩互层",
        },
        {
            "code": "J3",
            "name": "上侏罗统段",
            "thickness": "300 m 以上",
            "lithology": "火山碎屑岩",
        },
    ]


def format_fossil(value: str) -> str:
    """Declared pure formatting filter for fixed fossil data."""
    global fossil_filter_calls
    fossil_filter_calls += 1
    return f"化石标签:{value}"


def audit_side_effect(value: str) -> str:
    """Undeclared filter with an observable side effect."""
    global audit_filter_calls
    audit_filter_calls += 1
    return f"{value} [audit-call-{audit_filter_calls}]"


LAYOUT_V1 = """\
<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>地层报告</title></head>
<body>
<header>地层专项报告 · 父模板 layout-v1</header>
<main>
{% block report_content %}<p>父模板默认摘要：区域地层格架（layout-v1）</p>{% endblock %}
</main>
<footer>报告日期：{{ report_date }}</footer>
</body>
</html>
"""

LAYOUT_V2 = LAYOUT_V1.replace("父模板 layout-v1", "父模板 layout-v2").replace(
    "区域地层格架（layout-v1）", "区域地层格架（layout-v2，补充断裂控制说明）"
)

DETAIL_V1 = """\
<section class="today-detail" data-template="include-v1">
  <h4>当日观测明细（include-v1）</h4>
  <ul>
  {% for observation in request.observations %}
    <li>{{ observation }}</li>
  {% endfor %}
  </ul>
</section>
"""

DETAIL_V2 = """\
<section class="today-detail" data-template="include-v2">
  <h4>当日观测明细（include-v2，补充岩性描述）</h4>
  <ul>
  {% for observation in request.observations %}
    <li>{{ observation }}（已核对岩性）</li>
  {% endfor %}
  </ul>
</section>
"""

LAYER_NOTE = (
    '<p class="layer-note">固定层序说明：静态 include 产物同样进入片段指纹。</p>'
)


REPORT_TEMPLATE = """\
{% extends "layout.html" %}
{% block report_content %}
<section class="report">
  <h1>地层报告（{{ report_date }}）</h1>

  {% fragment_cache "inherited_summary" depends=summary_version context=["tenant"] %}
    <section class="block summary" data-block="inherited_summary">
      <h2>综合摘要（继承 super）</h2>
      {{ super() }}
      <p>租户：{{ tenant }}；摘要依赖版本：{{ summary_version }}</p>
    </section>
  {% endfragment_cache %}

  {% fragment_cache "fixed_lithology" depends=fixed_catalog_version %}
    <section class="block fixed-lithology" data-block="fixed_lithology">
      <h2>固定岩性段（昂贵且跨请求稳定）</h2>
      <p>目录版本：{{ fixed_catalog_version }}</p>
      <table>
        <thead>
          <tr><th>代号</th><th>地层</th><th>厚度</th><th>岩性</th></tr>
        </thead>
        <tbody>
        {% for layer in load_fixed_layers() %}
          <tr>
            <td>{{ layer.code }}</td>
            <td>{{ layer.name }}</td>
            <td>{{ layer.thickness }}</td>
            <td>{{ layer.lithology }}</td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
      {% include "layer_row_note.html" %}
    </section>
  {% endfragment_cache %}

  {% fragment_cache "fixed_fossils"
      depends=fixed_catalog_version
      pure_filters=["format_fossil"] %}
    <section class="block fixed-fossils" data-block="fixed_fossils">
      <h2>固定化石组合（显式声明纯过滤器）</h2>
      <ul>
      {% for fossil in fixed_fossils %}
        <li>{{ fossil.name }} / {{ fossil.age }} / {{ fossil.name|format_fossil }}</li>
      {% endfor %}
      </ul>
    </section>
  {% endfragment_cache %}

  {% fragment_cache "today_request" depends=request context=["report_date"] %}
    <section class="block today-request" data-block="today_request">
      <h2>当天请求数据</h2>
      <p>日期：{{ report_date }}；请求号：{{ request.request_id }}</p>
      <ul>
      {% for item in request.observations %}
        <li>{{ item }}</li>
      {% endfor %}
      </ul>
    </section>
  {% endfragment_cache %}

  {% fragment_cache "dynamic_include" depends=request context=["report_date"] %}
    <section class="block dynamic-include" data-block="dynamic_include">
      <h2>动态 include 片段</h2>
      {% include request.detail_template %}
    </section>
  {% endfragment_cache %}

  {% fragment_cache "audit_side_effect" %}
    <section class="block audit" data-block="audit_side_effect">
      <h2>未声明过滤器副作用</h2>
      <p>{{ "审计标记"|audit_side_effect }}</p>
    </section>
  {% endfragment_cache %}
</section>
{% endblock %}
"""

FIXED_FOSSILS = [
    {"name": "三叶虫", "age": "寒武纪"},
    {"name": "菊石", "age": "侏罗纪"},
]

REQUEST_A = {
    "report_date": "2026-12-06",
    "tenant": "east-basin",
    "summary_version": "summary-2026Q4",
    "fixed_catalog_version": "catalog-2026Q4",
    "fixed_fossils": [dict(item) for item in FIXED_FOSSILS],
    "request": {
        "request_id": "REQ-001",
        "detail_template": "today_detail.html",
        "observations": [
            "ZK-01：0–12 m 为粉质黏土",
            "ZK-01：12–48 m 为灰色砂岩",
        ],
    },
}

REQUEST_B = {
    **REQUEST_A,
    "fixed_fossils": [dict(item) for item in FIXED_FOSSILS],
    "request": {
        "request_id": "REQ-002",
        "detail_template": "today_detail.html",
        "observations": [
            "ZK-02：0–8 m 为耕植土",
            "ZK-02：8–35 m 为泥岩",
            "ZK-02：35–72 m 为含砾砂岩",
        ],
    },
}

REQUEST_C = {
    **REQUEST_A,
    "fixed_fossils": [dict(item) for item in FIXED_FOSSILS],
    "request": {
        "request_id": "REQ-003",
        "detail_template": "today_detail.html",
        "observations": [
            "ZK-03：0–15 m 为黄土状粉土",
            "ZK-03：15–60 m 为页岩与砂岩互层",
        ],
    },
}


def print_decision(decision: CacheDecision) -> None:
    icon = {
        "hit": "命中",
        "recompute": "重算",
        "bypass": "旁路重算",
    }[decision.outcome]
    print(f"    [{icon}] {decision.block}")
    for reason in decision.reasons:
        for line in reason.splitlines():
            print(f"        {line}")


async def main() -> int:
    templates = {
        "layout.html": LAYOUT_V1,
        "today_detail.html": DETAIL_V1,
        "layer_row_note.html": LAYER_NOTE,
        "report.html": REPORT_TEMPLATE,
    }
    loader = DictLoader(templates)
    cache = FragmentCache(name="stratigraphic-report")
    env = Environment(
        loader=loader,
        extensions=[FragmentCacheExtension],
        enable_async=True,
        autoescape=True,
    )
    env.fragment_cache = cache
    env.globals["load_fixed_layers"] = load_fixed_layers
    env.filters["format_fossil"] = format_fossil
    env.filters["audit_side_effect"] = audit_side_effect

    template = env.get_template("report.html")
    expected_matrix: list[tuple[str, list[str]]] = []
    outputs: dict[str, str] = {}

    phases = [
        ("第一次渲染：请求数据 A", REQUEST_A, "phase-a"),
        ("第一次换数据：请求数据 B", REQUEST_B, "phase-b"),
        ("第二次换数据：请求数据 C", REQUEST_C, "phase-c"),
    ]

    for label, data, phase_id in phases:
        print(f"\n=== {label} ===")
        event_count = len(cache.events())
        output = await template.render_async(**data)
        outputs[phase_id] = output
        events = cache.events()[event_count:]
        expected = [event.outcome for event in events]
        expected_matrix.append((phase_id, expected))
        for event in events:
            print_decision(event)

    print("\n=== 一次换模板：layout-v2 与 today_detail include-v2 一起发布 ===")
    templates["layout.html"] = LAYOUT_V2
    templates["today_detail.html"] = DETAIL_V2
    event_count = len(cache.events())
    outputs["phase-d"] = await template.render_async(**REQUEST_C)
    template_events = cache.events()[event_count:]
    expected_matrix.append(("phase-d", [event.outcome for event in template_events]))
    for event in template_events:
        print_decision(event)

    matrix = [outcomes for _phase, outcomes in expected_matrix]
    print("\n=== 块级结果矩阵 ===")
    block_names = [event.block for event in cache.events()[:6]]
    print("phase          " + "".join(f"{name:>22}" for name in block_names))
    for phase_id, outcomes in expected_matrix:
        print(f"{phase_id:14s}" + "".join(f"{outcome:>22}" for outcome in outcomes))

    print("\n=== 副作用与昂贵计算计数 ===")
    print(f"fixed_layer_calls={fixed_layer_calls} (期望 1)")
    print(f"format_fossil_calls={fossil_filter_calls} (期望 2，两块化石)")
    print(f"audit_filter_calls={audit_filter_calls} (期望 4，每渲染一次)")
    print(
        f"cache stats: hits={cache.hits}, recomputes={cache.recomputes}, "
        f"bypasses={cache.bypasses}"
    )

    expected = [
        ["recompute", "recompute", "recompute", "recompute", "recompute", "bypass"],
        ["hit", "hit", "hit", "recompute", "recompute", "bypass"],
        ["hit", "hit", "hit", "recompute", "recompute", "bypass"],
        ["recompute", "hit", "hit", "hit", "recompute", "bypass"],
    ]
    if matrix != expected:
        print("\nASSERTION FAILED: outcome matrix mismatch")
        print("expected:", expected)
        print("actual:  ", matrix)
        return 1

    if fixed_layer_calls != 1 or fossil_filter_calls != 2 or audit_filter_calls != 4:
        print("\nASSERTION FAILED: call counters mismatch")
        return 1

    if "layout-v2" not in outputs["phase-d"] or "layout-v1" not in outputs["phase-a"]:
        print("\nASSERTION FAILED: super template revision was not rendered")
        return 1
    if "include-v2" not in outputs["phase-d"] or "include-v1" not in outputs["phase-a"]:
        print("\nASSERTION FAILED: dynamic include revision was not rendered")
        return 1
    if "REQ-003" not in outputs["phase-c"] or "REQ-003" not in outputs["phase-d"]:
        print("\nASSERTION FAILED: latest request data missing")
        return 1

    print("\nASSERTIONS PASSED: 两次换数据、一次换模板的命中/重算边界均符合预期。")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
