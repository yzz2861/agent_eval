from __future__ import annotations

import io
from pathlib import Path

import pytest
from jinja2 import Environment
from jinja2 import FileSystemLoader
from jinja2.savepoint import AsyncBlockFallbackStream
from jinja2.savepoint import BlockFallbackStream
from jinja2.savepoint import namespace_attrs
from jinja2.utils import Namespace
from jinja2.utils import pass_context

BLOCK_NAME = "order_fragment"


STABLE_TEMPLATE = """\
{% block order_fragment %}{% macro stable_macro() %}STABLE-MACRO{% endmacro %}\
{% set order_ns.stable_macro = stable_macro %}\
{% set stable_ns = namespace(scope="stable") %}\
{% set order_ns.stable_namespace = stable_ns %}\
{% set order_ns.phase = "stable" %}STABLE-ORDER{% endblock %}\
"""

BEFORE_BUDGET_TEMPLATE = """\
{% block order_fragment %}{% macro new_macro() %}NEW-MACRO{% endmacro %}\
{% set order_ns.candidate_macro = new_macro %}\
{% set local_ns = namespace(scope="candidate", count=1) %}\
{% set local_ns.count = 2 %}\
{% set order_ns.local_namespace = local_ns %}\
{% set order_ns.phase = "new-before" %}\
{{ echo("NEW-BEFORE-") }}{{ echo("partial") }}{{ new_macro() }}\
{{ fail("before-budget") }}{% endblock %}\
"""

AFTER_BUDGET_TEMPLATE = """\
{% block order_fragment %}{% macro new_macro() %}NEW-AFTER-MACRO{% endmacro %}\
{% set order_ns.candidate_macro = new_macro %}\
{% set local_ns = namespace(scope="committed", count=7) %}\
{% set order_ns.local_namespace = local_ns %}\
{% set order_ns.phase = "new-after" %}\
{{ echo("NEW-COMMITTED") }}{{ fail("after-budget") }}{% endblock %}\
"""

ASYNC_BEFORE_TEMPLATE = """\
{% block order_fragment %}{% macro async_macro() %}ASYNC-MACRO{% endmacro %}\
{% set order_ns.async_macro = async_macro %}\
{% set local_ns = namespace(scope="async-candidate", count=3) %}\
{% set order_ns.local_namespace = local_ns %}\
{% set order_ns.phase = "async-new" %}\
{{ "ASYNC-NEW" | record_async(order_ns) }}{{ async_macro() }}\
{{ fail("async-before-budget") }}{% endblock %}\
"""

ASYNC_AFTER_TEMPLATE = """\
{% block order_fragment %}{% macro async_macro() %}ASYNC-AFTER-MACRO{% endmacro %}\
{% set order_ns.async_macro = async_macro %}\
{% set local_ns = namespace(scope="async-committed", count=9) %}\
{% set order_ns.local_namespace = local_ns %}\
{% set order_ns.phase = "async-after" %}\
{{ "ASYNC-COMMIT" | record_async(order_ns) }}\
{{ fail("async-after-budget") }}{% endblock %}\
"""

SUCCESS_TEMPLATE = """\
{% block order_fragment %}{% macro success_macro() %}SUCCESS-MACRO{% endmacro %}\
{% set order_ns.success_macro = success_macro %}\
{% set success_ns = namespace(scope="success", count=11) %}\
{% set order_ns.success_namespace = success_ns %}\
{% set order_ns.phase = "success" %}SUCCESS-FRAGMENT{% endblock %}\
"""


def echo(value: str) -> str:
    return value


def fail(message: str) -> str:
    raise RuntimeError(message)


@pass_context
async def record_async_filter(context, value: str, namespace: Namespace) -> str:
    attrs = namespace_attrs(namespace)
    attrs["async_filter_calls"] = int(attrs.get("async_filter_calls", 0)) + 1
    attrs["async_filter_value"] = value
    return f"{value}:async"


def make_loader(tmp_path: Path) -> FileSystemLoader:
    templates = tmp_path / "templates"
    templates.mkdir()
    sources = {
        "stable.html": STABLE_TEMPLATE,
        "new_before.html": BEFORE_BUDGET_TEMPLATE,
        "new_after.html": AFTER_BUDGET_TEMPLATE,
        "async_new.html": ASYNC_BEFORE_TEMPLATE,
        "async_after.html": ASYNC_AFTER_TEMPLATE,
        "success.html": SUCCESS_TEMPLATE,
    }
    for name, source in sources.items():
        (templates / name).write_text(source, encoding="utf-8")
    return FileSystemLoader(templates)


def drain_sync(stream: BlockFallbackStream) -> tuple[list[str], bytes]:
    chunks: list[str] = []
    sink = io.BytesIO()
    for chunk in stream:
        chunks.append(chunk)
        sink.write(chunk.encode("utf-8"))
    return chunks, sink.getvalue()


async def drain_async(stream: AsyncBlockFallbackStream) -> tuple[list[str], bytes]:
    chunks: list[str] = []
    sink = io.BytesIO()
    async for chunk in stream:
        chunks.append(chunk)
        sink.write(chunk.encode("utf-8"))
    return chunks, sink.getvalue()


def test_real_loader_two_sync_streams_boundary_and_namespace(
    tmp_path: Path,
) -> None:
    loader = make_loader(tmp_path)
    environment = Environment(loader=loader)

    before_namespace = Namespace(version="order-v1", phase="stable-baseline")
    before_stream = BlockFallbackStream.from_loader(
        environment,
        "new_before.html",
        "stable.html",
        block_name=BLOCK_NAME,
        context_vars={
            "order_ns": before_namespace,
            "echo": echo,
            "fail": fail,
        },
        defer_bytes=64,
    )
    before_chunks, before_bytes = drain_sync(before_stream)
    before_attrs = namespace_attrs(before_namespace)

    assert before_stream.status == "fallback_complete"
    assert before_chunks == ["STABLE-ORDER"]
    assert before_bytes == b"STABLE-ORDER"
    assert before_stream.emitted_bytes == 12
    assert before_stream.state.candidate_bytes == 27
    assert before_stream.state.discarded_bytes == 27
    assert [event.kind for event in before_stream.events] == [
        "rollback",
        "fallback_start",
        "fallback_complete",
    ]
    assert before_attrs["phase"] == "stable"
    assert "candidate_macro" not in before_attrs
    assert "local_namespace" not in before_attrs
    assert namespace_attrs(before_attrs["stable_namespace"]) == {
        "scope": "stable",
    }
    assert callable(before_attrs["stable_macro"])
    assert before_namespace.stable_macro() == "STABLE-MACRO"

    after_namespace = Namespace(version="order-v2", phase="stable-baseline")
    after_stream = BlockFallbackStream.from_loader(
        environment,
        "new_after.html",
        "stable.html",
        block_name=BLOCK_NAME,
        context_vars={
            "order_ns": after_namespace,
            "echo": echo,
            "fail": fail,
        },
        defer_bytes=13,
    )
    after_sink = io.BytesIO()

    with pytest.raises(RuntimeError, match="after-budget"):
        for chunk in after_stream:
            after_sink.write(chunk.encode("utf-8"))

    after_attrs = namespace_attrs(after_namespace)

    assert after_stream.status == "failed_after_commit"
    assert after_sink.getvalue() == b"NEW-COMMITTED"
    assert after_stream.emitted_bytes == 13
    assert after_stream.state.candidate_bytes == 13
    assert after_stream.events[0].kind == "budget_commit"
    assert after_stream.events[0].bytes == 13
    assert after_attrs["phase"] == "new-after"
    assert "stable_macro" not in after_attrs
    assert namespace_attrs(after_attrs["local_namespace"]) == {
        "scope": "committed",
        "count": 7,
    }
    assert callable(after_attrs["candidate_macro"])
    assert after_namespace.candidate_macro() == "NEW-AFTER-MACRO"


def test_real_loader_async_stream_rolls_back_uncommitted_scope(
    tmp_path: Path, run_async_fn
) -> None:
    loader = make_loader(tmp_path)

    async def scenario() -> tuple[list[str], bytes, Namespace, str]:
        environment = Environment(loader=loader, enable_async=True)
        environment.filters["record_async"] = record_async_filter
        order_namespace = Namespace(version="order-async", phase="stable-baseline")
        stream = AsyncBlockFallbackStream.from_loader(
            environment,
            "async_new.html",
            "stable.html",
            block_name=BLOCK_NAME,
            context_vars={"order_ns": order_namespace, "fail": fail},
            defer_bytes=64,
        )
        chunks, written = await drain_async(stream)
        stable_macro = await order_namespace.stable_macro()
        return chunks, written, order_namespace, stable_macro

    chunks, written, order_namespace, stable_macro = run_async_fn(scenario)
    attrs = namespace_attrs(order_namespace)

    assert chunks == ["STABLE-ORDER"]
    assert written == b"STABLE-ORDER"
    assert stable_macro == "STABLE-MACRO"
    assert attrs["phase"] == "stable"
    assert "async_macro" not in attrs
    assert "local_namespace" not in attrs
    assert "async_filter_calls" not in attrs
    assert "async_filter_value" not in attrs
    assert namespace_attrs(attrs["stable_namespace"]) == {
        "scope": "stable",
    }


def test_async_committed_failure_keeps_candidate_scope(
    tmp_path: Path, run_async_fn
) -> None:
    loader = make_loader(tmp_path)

    async def scenario() -> tuple[bytes, Namespace, str]:
        environment = Environment(loader=loader, enable_async=True)
        environment.filters["record_async"] = record_async_filter
        order_namespace = Namespace(version="order-async-after")
        stream = AsyncBlockFallbackStream.from_loader(
            environment,
            "async_after.html",
            None,
            block_name=BLOCK_NAME,
            context_vars={"order_ns": order_namespace, "fail": fail},
            defer_bytes=12,
        )
        sink = io.BytesIO()
        with pytest.raises(RuntimeError, match="async-after-budget"):
            async for chunk in stream:
                sink.write(chunk.encode("utf-8"))
        candidate_macro = await order_namespace.async_macro()
        return sink.getvalue(), order_namespace, candidate_macro

    written, order_namespace, candidate_macro = run_async_fn(scenario)
    attrs = namespace_attrs(order_namespace)

    assert written == b"ASYNC-COMMIT:async"
    assert candidate_macro == "ASYNC-AFTER-MACRO"
    assert attrs["phase"] == "async-after"
    assert namespace_attrs(attrs["local_namespace"]) == {
        "scope": "async-committed",
        "count": 9,
    }
    assert attrs["async_filter_calls"] == 1
    assert attrs["async_filter_value"] == "ASYNC-COMMIT"


def test_successful_primary_commit_keeps_namespace(tmp_path: Path) -> None:
    loader = make_loader(tmp_path)
    environment = Environment(loader=loader)
    order_namespace = Namespace(version="order-success")
    stream = BlockFallbackStream.from_loader(
        environment,
        "success.html",
        None,
        block_name=BLOCK_NAME,
        context_vars={"order_ns": order_namespace},
        defer_bytes=64,
    )
    chunks, written = drain_sync(stream)

    assert stream.status == "primary_committed"
    assert chunks == ["SUCCESS-FRAGMENT"]
    assert written == b"SUCCESS-FRAGMENT"
    assert order_namespace.phase == "success"
    assert namespace_attrs(order_namespace.success_namespace) == {
        "scope": "success",
        "count": 11,
    }
    assert order_namespace.success_macro() == "SUCCESS-MACRO"


def test_invalid_defer_budget_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="defer_bytes"):
        BlockFallbackStream(
            None,  # type: ignore[arg-type]
            lambda context: iter(()),
            defer_bytes=-1,
        )
