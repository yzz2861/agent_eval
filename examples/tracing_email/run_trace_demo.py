#!/usr/bin/env python3
"""Demonstrate call-level Jinja tracing for the fill_code email puzzle.

Scenario 1 (email_broken.html): renders half the email then fails with
StrictUndefined because email.fill_code is missing without a default.
Scenario 2 (email_ok.html): the corrected template; missing fill_code is
handled by default; macros, includes, loop vars and short-circuit are traced.

Run: python examples/tracing_email/run_trace_demo.py
"""

from __future__ import annotations

import sys
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from jinja2 import Environment  # noqa: E402
from jinja2 import FileSystemLoader  # noqa: E402
from jinja2 import StrictUndefined  # noqa: E402
from jinja2 import UndefinedError  # noqa: E402
from jinja2.tracing import TraceCollector  # noqa: E402

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

EMAIL_DATA = {
    "subject": "登录安全通知",
    "to": "zhang@example.com",
    "address": "zhang@example.com",
    "code": "482913",
    "notify": False,
    "announce": "",
    "channels": [
        {"name": "短信通道", "code": "SMS-01", "enabled": False},
        {
            "name": "邮件通道",
            "code": "MAIL-02",
            "enabled": True,
            "fill_code": "FC-MAIL-9",
        },
    ],
}

BROKEN_LINE = 9
OK_DEFAULT_LINE = 14
OK_NOTIFY_IF_LINE = 15
OK_OR_LINE = 18


def find_template_frames(exc, template_name):
    frames = []
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        if Path(code.co_filename).name == template_name:
            frames.append((code.co_filename, tb.tb_lineno, code.co_name))
        tb = tb.tb_next
    return frames


def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def report_checks(checks):
    failed = 0
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
        if not passed:
            failed += 1
    return failed


def run_broken(env):
    section("场景一：email_broken.html —— 渲染一半后在 StrictUndefined 下抛错")
    template = env.get_template("email_broken.html")
    collector = TraceCollector()

    partial_chunks = []
    error = None
    generator = template.generate(tracer=collector, email=EMAIL_DATA)
    try:
        for chunk in generator:
            partial_chunks.append(chunk)
    except UndefinedError as exc:
        error = exc

    partial_output = "".join(partial_chunks)
    print("---- 抛错前已经产出的模板输出（前半封邮件） ----")
    print(partial_output, end="" if partial_output.endswith("\n") else "\n")
    print("---- 异常 ----")
    assert error is not None, "broken template was expected to raise UndefinedError"
    print(f"{type(error).__name__}: {error}")
    frames = find_template_frames(error, "email_broken.html")
    if frames:
        print("重写后的模板定位:", frames[-1])

    print("---- 追踪事件（完整） ----")
    print(collector.format_report())

    last = collector.events[-1]
    print("---- 结论 ----")
    print(
        f"最后一次取值: {last.kind} {last.path!r} "
        f"@ {last.template}:{last.lineno} status={last.status}"
    )

    checks = [
        ("异常类型是 UndefinedError", isinstance(error, UndefinedError)),
        ("异常信息指向 fill_code", "fill_code" in str(error)),
        (
            "最后一个事件是 email_broken.html:9 的 email.fill_code",
            last.kind == "attr"
            and last.path == "email.fill_code"
            and last.template == "email_broken.html"
            and last.lineno == BROKEN_LINE
            and last.status == "undefined",
        ),
        (
            "include 片段被追踪到 email_part.html",
            any(
                event.template == "email_part.html" and event.path == "email.subject"
                for event in collector.events
            ),
        ),
        (
            "循环变量按两次迭代被追踪",
            sum(
                event.path == "item.name" and event.kind == "attr"
                for event in collector.events
            )
            == 2,
        ),
    ]
    return report_checks(checks)


def run_ok(env):
    section("场景二：email_ok.html —— 正确模板（default / 宏 / include / 循环 / 短路）")
    template = env.get_template("email_ok.html")
    collector = TraceCollector()

    output = template.render(tracer=collector, email=EMAIL_DATA)
    plain_output = template.render(email=EMAIL_DATA)

    print("---- 最终渲染输出 ----")
    print(output)
    print("---- 追踪事件（完整） ----")
    print(collector.format_report())

    fill_defaults = [
        event
        for event in collector.events
        if event.kind == "default"
        and event.path == "email.fill_code"
        and event.status == "applied"
    ]
    notify_line_events = [
        event
        for event in collector.events
        if event.path == "email.fill_code"
        and event.kind == "attr"
        and event.lineno == OK_NOTIFY_IF_LINE
    ]
    or_line_events = [
        event
        for event in collector.events
        if event.path == "email.fill_code"
        and event.kind == "attr"
        and event.lineno == OK_OR_LINE
    ]
    imported_macro_events = [
        event for event in collector.events if event.template == "email_macros.html"
    ]
    inline_macro_events = [
        event
        for event in collector.events
        if event.template == "email_ok.html"
        and event.path in {"channel.name", "channel.code"}
    ]

    print("---- 结论 ----")
    for event in fill_defaults:
        print(
            f"default 兜底: {event.path} @ {event.template}:{event.lineno}"
            f" -> {event.detail} (linked access seq #{event.parent_seq})"
        )
    print(
        f"第 {OK_NOTIFY_IF_LINE} 行 notify=False 的 if 条件中，"
        f"email.fill_code 取值次数 = {len(notify_line_events)}（短路，未走到）"
    )
    print(
        f"第 {OK_OR_LINE} 行 or 右侧 email.fill_code 取值次数 = "
        f"{len(or_line_events)}（announce 为空串，继续求值并由 default 兜底）"
    )
    print(
        "跨模板导入宏事件:",
        [(e.path, e.template, e.lineno) for e in imported_macro_events],
    )
    print(
        "同模板内联宏事件:",
        [(e.path, e.lineno) for e in inline_macro_events],
    )

    checks = [
        ("带追踪与不带追踪的输出完全一致", output == plain_output),
        ("输出包含 default 兜底文案", "未提供（default 兜底）" in output),
        ("输出包含循环中已定义的备用码", "FC-MAIL-9" in output),
        (
            "输出中没有任何追踪数据",
            "TraceEvent" not in output and "Jinja access trace" not in output,
        ),
        (
            "第 14 行缺失的 fill_code 被 default 处理",
            any(
                event.lineno == OK_DEFAULT_LINE and event.parent_seq is not None
                for event in fill_defaults
            ),
        ),
        (
            "第 15 行布尔短路使 fill_code 完全未求值",
            len(notify_line_events) == 0,
        ),
        (
            "第 18 行 or 右侧 fill_code 被求值并兜底",
            len(or_line_events) == 1
            and any(
                event.kind == "default"
                and event.path == "email.fill_code"
                and event.lineno == OK_OR_LINE
                for event in collector.events
            ),
        ),
        (
            "导入宏的取值定位在 email_macros.html",
            any(event.path == "channel.name" for event in imported_macro_events),
        ),
        (
            "同模板宏的取值定位在 email_ok.html:19",
            any(
                event.path == "channel.name" and event.lineno == 19
                for event in inline_macro_events
            ),
        ),
        (
            "include 片段的取值定位在 email_part.html",
            any(event.template == "email_part.html" for event in collector.events),
        ),
    ]
    return report_checks(checks)


def main():
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        undefined=StrictUndefined,
    )
    print(f"Jinja tracing demo (jinja2 from {SRC})")
    failed = run_broken(env)
    failed += run_ok(env)
    section("总结果")
    if failed:
        print(f"{failed} 项检查失败")
        return 1
    print("全部检查通过：追踪完整覆盖两种场景，且未改变输出与 StrictUndefined 异常。")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        traceback.print_exc()
        raise SystemExit(2) from None
