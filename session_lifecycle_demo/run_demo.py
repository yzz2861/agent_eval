#!/usr/bin/env python3
"""Run the three preview-session scenarios and compare browser directives
with backend state.

Primary harness: a direct WSGI call that records the exact status/headers
handed to start_response (the session directive the browser receives) and
drives the body iterator, so a first-chunk failure is observed after the
response was finalized.

Cross-check: a real loopback HTTP server (Werkzeug dev server) and
http.client show the wire-level behavior, including server header flushing.

Writes report.json and REPORT.md next to this script. Exits non-zero if the
core protocol invariants do not hold.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE))

from demo_app import create_app  # noqa: E402
from preview_backend import COOKIE_NAME  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402
from werkzeug.test import EnvironBuilder  # noqa: E402

SCENARIOS = [
    ("normal_redirect", "/go-redirect", "普通重定向"),
    ("empty_stream", "/empty-stream", "空流"),
    ("first_chunk_failure", "/first-chunk-fail", "首块失败"),
]

SID_RE = re.compile(COOKIE_NAME + r"=([0-9a-f]+)")
NL = chr(10)


def wsgi_call(app, path, cookie=None):
    headers = {"Cookie": cookie} if cookie else None
    environ = EnvironBuilder(path=path, method="GET", headers=headers).get_environ()
    captured = {"status": None, "headers": []}

    def start_response(status, response_headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = list(response_headers)

    result = app(environ, start_response)
    chunks = []
    error = None
    try:
        for chunk in result:
            chunks.append(chunk)
    except BaseException as exc:  # the stream outcome under observation
        error = type(exc).__name__ + ": " + str(exc)
    finally:
        close = getattr(result, "close", None)
        if callable(close):
            close()

    response_headers = captured["headers"]
    return {
        "status": captured["status"],
        "set_cookie": [
            value for key, value in response_headers if key.lower() == "set-cookie"
        ],
        "location": next(
            (value for key, value in response_headers if key.lower() == "location"),
            None,
        ),
        "state_header": next(
            (
                value
                for key, value in response_headers
                if key.lower() == "x-preview-session-state"
            ),
            None,
        ),
        "body": b"".join(chunks),
        "error": error,
    }


def sid_from_cookies(set_cookies):
    for value in set_cookies:
        match = SID_RE.search(value)
        if match:
            return match.group(1)
    return None


def run_wsgi_section():
    app, store = create_app()
    rows = []
    landing = None

    for key, path, label in SCENARIOS:
        marker = len(store.events)
        outcome = wsgi_call(app, path)
        primary_events = [dict(event) for event in store.events[marker:]]
        sid = sid_from_cookies(outcome["set_cookie"])
        record = store.records.get(sid) if sid else None
        rows.append(
            {
                "key": key,
                "label": label,
                "path": path,
                "status": outcome["status"],
                "set_cookie": outcome["set_cookie"],
                "location": outcome["location"],
                "state_header": outcome["state_header"],
                "body_len": len(outcome["body"]),
                "body_preview": outcome["body"][:160].decode("utf-8", "replace"),
                "iteration_error": outcome["error"],
                "sid": sid,
                "backend_record": dict(record) if record else None,
                "primary_events": primary_events,
            }
        )

        if key == "normal_redirect" and sid:
            landing_outcome = wsgi_call(app, "/landing", cookie=COOKIE_NAME + "=" + sid)
            landing = {
                "request": "GET /landing with Cookie " + COOKIE_NAME + "=" + sid,
                "status": landing_outcome["status"],
                "body": landing_outcome["body"].decode("utf-8", "replace"),
                "error": landing_outcome["error"],
            }

    by_key = {row["key"]: row for row in rows}
    redirect_row = by_key["normal_redirect"]
    empty_row = by_key["empty_stream"]
    fail_row = by_key["first_chunk_failure"]
    fail_aborts = [
        event for event in fail_row["primary_events"] if event["kind"] == "abort"
    ]

    checks = [
        (
            "普通重定向：3xx 且浏览器收到 Set-Cookie 会话指令",
            bool(redirect_row["status"] and redirect_row["status"].startswith("3"))
            and bool(redirect_row["set_cookie"]),
        ),
        (
            "普通重定向：流成功起流后后端状态为 committed",
            bool(redirect_row["backend_record"])
            and redirect_row["backend_record"]["state"] == "committed",
        ),
        (
            "空流：200、空响应体且带 Set-Cookie",
            empty_row["status"] == "200 OK"
            and empty_row["body_len"] == 0
            and bool(empty_row["set_cookie"]),
        ),
        (
            "空流：空流正常结束后后端状态为 committed",
            bool(empty_row["backend_record"])
            and empty_row["backend_record"]["state"] == "committed",
        ),
        (
            "首块失败：迭代期抛出渲染错误",
            fail_row["iteration_error"] is not None
            and "first chunk render failed" in fail_row["iteration_error"],
        ),
        (
            "首块失败：响应定稿时的 Set-Cookie 已交给 start_response",
            fail_row["status"] == "200 OK" and bool(fail_row["set_cookie"]),
        ),
        (
            "首块失败：准备态被准确回收为 rolled_back",
            bool(fail_row["backend_record"])
            and fail_row["backend_record"]["state"] == "rolled_back",
        ),
        (
            "首块失败：abort 阶段标记为 stream 且 confirmed=False",
            len(fail_aborts) == 1
            and fail_aborts[0]["phase"] == "stream"
            and fail_aborts[0]["confirmed"] is False,
        ),
    ]

    return {
        "rows": rows,
        "landing": landing,
        "store": store.snapshot(),
        "checks": checks,
    }


def run_http_section():
    app, store = create_app()
    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    rows = []
    transport_error = None
    try:
        for key, path, label in SCENARIOS:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            status = None
            headers = []
            body = b""
            error = None
            try:
                connection.request("GET", path, headers={"Connection": "close"})
                response = connection.getresponse()
                status = response.status
                headers = response.getheaders()
                try:
                    body = response.read()
                except Exception as exc:  # truncated stream over the wire
                    error = type(exc).__name__ + ": " + str(exc)
            except Exception as exc:
                transport_error = type(exc).__name__ + ": " + str(exc)
                error = transport_error
            finally:
                connection.close()

            set_cookies = [
                value for key, value in headers if key.lower() == "set-cookie"
            ]
            sid = sid_from_cookies(set_cookies)
            record = store.records.get(sid) if sid else None
            rows.append(
                {
                    "key": key,
                    "label": label,
                    "path": path,
                    "http_status": status,
                    "set_cookie": set_cookies,
                    "body_len": len(body),
                    "body_preview": body[:160].decode("utf-8", "replace"),
                    "read_error": error,
                    "sid": sid,
                    "backend_state": record["state"] if record else None,
                }
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    return {
        "base_url": "http://127.0.0.1:" + str(port),
        "rows": rows,
        "transport_error": transport_error,
    }


def render_markdown(report):
    lines = []
    add = lines.append
    add("# 会话准备/确认回调三场景对照报告")
    add("")
    add(
        "由 session_lifecycle_demo/run_demo.py 自动生成。框架改动位于 "
        "src/flask/sessions.py（prepare_session / confirm_session / "
        "abort_session / SessionCallbackPhase）与 src/flask/app.py"
        "（process_response 与 wsgi_app 生命周期接线）。"
    )
    add("")
    add(
        "协议时序：响应定稿（after_request 之后）调用 prepare_session 暂存并下发 "
        "Set-Cookie；首个数据块成功产出（或空流耗尽）后调用 confirm_session 提交；"
        "迭代失败按 stream 阶段、start_response/定稿失败按 finalize 阶段、"
        "提前关闭按 close 阶段调用 abort_session 回收准备态。"
    )
    add("")
    wsgi = report["wsgi_section"]
    add("## 一、WSGI 指令捕获（等价浏览器收到的会话指令）")
    add("")
    add(
        "| 场景 | 客户端状态 | 浏览器所得 Set-Cookie | 响应体/迭代结果 "
        "| 后端状态 | 关键事件 |"
    )
    add("| --- | --- | --- | --- | --- | --- |")
    for row in wsgi["rows"]:
        cookie = row["set_cookie"][0] if row["set_cookie"] else "（无）"
        outcome = row["iteration_error"] or f"body {row['body_len']} bytes"
        state = (
            row["backend_record"]["state"] if row["backend_record"] else "（无记录）"
        )
        events = ", ".join(
            event["kind"]
            + (":" + str(event.get("phase")) if event["kind"] == "abort" else "")
            for event in row["primary_events"]
        )
        add(
            f"| {row['label']} | {row['status']} | {cookie} | "
            f"{outcome} | {state} | {events} |"
        )
    add("")
    landing = wsgi.get("landing")
    if landing:
        add("### 重定向后携带 Cookie 访问 /landing")
        add("")
        add("- 请求：" + landing["request"])
        add("- 状态：" + str(landing["status"]))
        add("- 响应：" + landing["body"])
        add("")
    add("## 二、真实回环 HTTP（Werkzeug 开发服务器 + http.client）")
    add("")
    http_section = report["http_section"]
    if http_section.get("transport_error"):
        add(
            "HTTP 传输段在当前环境不可用："
            + str(http_section["transport_error"])
            + "；上表的 WSGI 指令捕获已覆盖同样的生命周期。"
        )
        add("")
    else:
        add(
            "服务地址："
            + http_section["base_url"]
            + "（请求不携带 Cookie，每场景独立会话）。"
        )
        add("")
        add("| 场景 | HTTP 状态 | 线上 Set-Cookie | 响应体 | 后端状态 |")
        add("| --- | --- | --- | --- | --- |")
        for row in http_section["rows"]:
            if row["set_cookie"]:
                cookie = row["set_cookie"][0]
            else:
                cookie = "（无；首块失败时服务器回滚响应头并改发 500）"
            body = row["read_error"] or f"{row['body_len']} bytes"
            add(
                f"| {row['label']} | {row['http_status']} | {cookie} | "
                f"{body} | {row['backend_state'] or '（无）'} |"
            )
        add("")
        add(
            "说明：Werkzeug 开发服务器在首个 write 时才真正发送响应头；首块生成失败时"
            "尚无字节写出，服务器回滚已设置的状态/响应头并执行默认 500 响应，因此线上"
            "客户端看到 500 且没有原 Set-Cookie；而 WSGI 层在 start_response 时已拿到"
            "定稿的会话指令（见第一节）。两类传输下后端准备态都已由 "
            "abort(stream) 回收。"
        )
        add("")
    add("## 三、不变量检查")
    add("")
    all_ok = True
    for description, ok in wsgi["checks"]:
        all_ok = all_ok and ok
        mark = "x" if ok else " "
        add(f"- [{mark}] {description}")
    add("")
    add(
        "结论："
        + ("全部核心不变量通过。" if all_ok else "存在未通过的检查，见上方标记。")
    )
    add("")
    return NL.join(lines), all_ok


def main():
    wsgi_section = run_wsgi_section()
    try:
        http_section = run_http_section()
    except BaseException as exc:  # noqa: BLE001 - socket may be blocked by sandbox
        # Werkzeug's server constructor calls sys.exit() when bind fails,
        # which is a SystemExit rather than an Exception.
        detail = str(exc) or getattr(exc, "code", None) or type(exc).__name__
        http_section = {
            "rows": [],
            "transport_error": type(exc).__name__ + ": " + str(detail),
        }

    report = {"wsgi_section": wsgi_section, "http_section": http_section}
    (HERE / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    markdown, all_ok = render_markdown(report)
    (HERE / "REPORT.md").write_text(markdown, encoding="utf-8")

    print(markdown)
    print("REPORT written to", HERE / "REPORT.md")
    print("JSON written to", HERE / "report.json")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
