#!/usr/bin/env python3
"""Record Starlette streaming-template behavior for two failure placements.

This script drives the real Starlette ASGI stack with the shared template
tests/templates/admin_chunks.html. The same template is exercised in two
scenarios:

* mode=first raises while rendering the variable inside the first segment.
  With the streaming response priming its first chunk before sending
  http.response.start, the error reaches the application exception handler
  before the response is committed, so an error page with status 500 is sent.
* mode=second renders the first segment successfully (status 200 and the
  first segment bytes are received); the second-segment variable then fails
  after the response has started, so the stream aborts and the status code
  can no longer change.

The script prints a table of status codes and received byte counts and writes
a JSON report to streaming_template_report.json at the repository root.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

import jinja2

from starlette.applications import Starlette
from starlette.responses import HTMLResponse
from starlette.routing import Route
from starlette.templating import Jinja2Templates
from starlette.types import Scope

REPO_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = REPO_ROOT / "tests" / "templates"
TEMPLATE_NAME = "admin_chunks.html"
REPORT_PATH = REPO_ROOT / "streaming_template_report.json"
NEWLINE = chr(10)

ERROR_PAGE = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>渲染失败</title></head>
<body>
  <h1>500 · 页面渲染失败</h1>
  <p>错误发生在首个分块提交之前，已由应用的异常处理路径接管并返回本错误页。</p>
</body>
</html>
"""


class SegmentRenderError(jinja2.TemplateError):
    """Simulates a Jinja variable rendering failure."""


class FailingValue:
    """A context value whose string conversion always fails."""

    def __init__(self, label: str) -> None:
        self.label = label

    def __str__(self) -> str:
        raise SegmentRenderError("模板变量渲染失败：" + self.label)


def build_app() -> Starlette:
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))

    async def admin(request: Any) -> Any:
        mode = request.query_params.get("mode", "first")
        context = {
            "first_value": (FailingValue("first_value（首段变量）") if mode == "first" else "首段指标正常"),
            "second_value": (FailingValue("second_value（第二段变量）") if mode == "second" else "第二段明细正常"),
        }
        return templates.TemplateResponse(request, TEMPLATE_NAME, context, stream=True)

    async def handle_template_error(request: Any, exc: Exception) -> HTMLResponse:
        return HTMLResponse(ERROR_PAGE, status_code=500)

    return Starlette(
        routes=[Route("/admin", admin)],
        exception_handlers={jinja2.TemplateError: handle_template_error},
    )


def build_scope(mode: str) -> Scope:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/admin",
        "raw_path": b"/admin",
        "query_string": ("mode=" + mode).encode("utf-8"),
        "headers": [(b"host", b"testserver")],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
        "root_path": "",
    }


def root_cause(exc: BaseException) -> BaseException:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        next_exc = current.__cause__ or current.__context__
        if next_exc is None:
            return current
        current = next_exc
    return exc


async def run_scenario(app: Starlette, mode: str) -> dict[str, Any]:
    messages: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    raised: Exception | None = None
    try:
        await app(build_scope(mode), receive, send)
    except Exception as exc:
        raised = exc

    start = next((message for message in messages if message["type"] == "http.response.start"), None)
    body_messages = [message for message in messages if message["type"] == "http.response.body"]
    received = b"".join(bytes(message.get("body", b"")) for message in body_messages)
    cause = root_cause(raised) if raised is not None else None

    record: dict[str, Any] = {
        "scenario": mode,
        "failure_segment": "first" if mode == "first" else "second",
        "template": "tests/templates/" + TEMPLATE_NAME,
        "http_status": start["status"] if start is not None else None,
        "bytes_received": len(received),
        "body_frames": [
            {
                "bytes": len(bytes(message.get("body", b""))),
                "more_body": bool(message.get("more_body", False)),
            }
            for message in body_messages
        ],
        "segment_1_bytes_present": b'id="segment-1"' in received,
        "segment_2_bytes_present": b'id="segment-2"' in received,
        "error_page_returned": ERROR_PAGE.encode("utf-8") in received,
        "app_raised": type(raised).__name__ if raised is not None else None,
        "root_error": (type(cause).__name__ + ": " + str(cause)) if cause is not None else None,
    }

    if mode == "first":
        record["expected"] = {
            "http_status": 500,
            "error_page_returned": True,
            "segment_1_bytes_present": False,
        }
        record["matches_expectation"] = (
            record["http_status"] == 500
            and record["error_page_returned"] is True
            and record["segment_1_bytes_present"] is False
        )
    else:
        record["expected"] = {
            "http_status": 200,
            "segment_1_bytes_present": True,
            "segment_2_bytes_present": False,
        }
        record["matches_expectation"] = (
            record["http_status"] == 200
            and record["segment_1_bytes_present"] is True
            and record["segment_2_bytes_present"] is False
            and raised is not None
        )
    return record


def render_table(records: list[dict[str, Any]]) -> str:
    header = f"{'场景':<10}{'失败段':<8}{'HTTP状态':<10}{'收到字节':<10}{'错误页':<8}{'首段字节':<9}{'第二段字节':<9}"
    lines = [
        "== Starlette 模板分块流式下发：同一模板两段失败实验 ==",
        "模板: tests/templates/" + TEMPLATE_NAME,
        "",
        header,
        "-" * len(header.encode("utf-8")),
    ]
    for record in records:
        lines.append(
            f"{record['scenario']:<10}{record['failure_segment']:<8}"
            f"{str(record['http_status']):<10}{record['bytes_received']:<10}"
            f"{str(record['error_page_returned']):<8}{str(record['segment_1_bytes_present']):<9}"
            f"{str(record['segment_2_bytes_present']):<9}"
        )
        if record.get("root_error"):
            lines.append("  根因: " + record["root_error"])
    lines.append("")
    for record in records:
        verdict = "符合预期" if record["matches_expectation"] else "不符合预期"
        lines.append(f"[{record['scenario']}] {verdict}")
    return NEWLINE.join(lines)


async def amain(output: Path) -> int:
    app = build_app()
    records = [await run_scenario(app, mode) for mode in ("first", "second")]
    report = {"template": "tests/templates/" + TEMPLATE_NAME, "records": records}
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + NEWLINE, encoding="utf-8")
    print(render_table(records))
    print(NEWLINE + "JSON 记录已写入: " + str(output))
    return 0 if all(record["matches_expectation"] for record in records) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=REPORT_PATH, help="JSON report path")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(amain(args.output)))


if __name__ == "__main__":
    main()
