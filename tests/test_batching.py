from __future__ import annotations

import asyncio
import typing as t

import pytest

from jinja2 import BatchExtension
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2.exceptions import TemplateRuntimeError
from jinja2.exceptions import TemplateSyntaxError


class FakeNoteBackend:
    """Stand-in for a note service that records every batched request."""

    def __init__(
        self,
        data: dict[t.Any, t.Any] | None = None,
        *,
        fail_keys: t.Container[t.Any] = (),
    ) -> None:
        self.data = {"a": "note-a", "b": "note-b", "c": "note-c"}
        if data is not None:
            self.data.update(data)
        self.fail_keys = fail_keys
        self.batches: list[list[t.Any]] = []
        self.request_count = 0

    def fetch(self, keys: t.Iterable[t.Any]) -> dict[t.Any, t.Any]:
        keys = list(keys)
        self.batches.append(keys)
        self.request_count += 1
        for key in keys:
            if key in self.fail_keys:
                raise RuntimeError(f"backend failed for {key!r}")
        return {key: self.data[key] for key in keys if key in self.data}

    async def fetch_async(
        self, keys: t.Iterable[t.Any]
    ) -> dict[t.Any, t.Any]:
        await asyncio.sleep(0)
        return self.fetch(keys)


CLAUSES = [
    {"id": 1, "note_id": "a"},
    {"id": 2, "note_id": "a"},
    {"id": 3, "note_id": "b"},
    {"id": 4, "note_id": "c"},
]

LOOP_SOURCE = "".join(
    [
        "{% batch backend.fetch as note %}",
        "{% for clause in clauses %}",
        "{{ clause.id }}:{{ note(clause.note_id) }};",
        "{% endfor %}",
        "{% endbatch %}",
    ]
)


def make_env(*, enable_async: bool = False) -> Environment:
    return Environment(extensions=[BatchExtension], enable_async=enable_async)


def test_loop_merges_reads_into_one_request_and_keeps_order() -> None:
    backend = FakeNoteBackend()
    env = make_env()
    result = env.from_string(LOOP_SOURCE).render(
        backend=backend, clauses=CLAUSES
    )

    assert result == "1:note-a;2:note-a;3:note-b;4:note-c;"
    assert backend.request_count == 1
    # Duplicate record numbers are requested only once, in first-seen order.
    assert backend.batches == [["a", "b", "c"]]


def test_async_loop_merges_reads(run_async_fn: t.Any) -> None:
    backend = FakeNoteBackend()
    env = make_env(enable_async=True)
    template = env.from_string(LOOP_SOURCE)

    async def render() -> str:
        return await template.render_async(backend=backend, clauses=CLAUSES)

    result = run_async_fn(render)
    assert result == "1:note-a;2:note-a;3:note-b;4:note-c;"
    assert backend.request_count == 1
    assert backend.batches == [["a", "b", "c"]]


def test_unentered_branch_never_reads_data() -> None:
    backend = FakeNoteBackend()
    source = (
        "{% batch backend.fetch as note %}"
        "[{% if false %}{{ note('never') }}{% endif %}]"
        "{% if true %}{{ note('a') }}{% endif %}"
        "{% endbatch %}"
    )
    result = make_env().from_string(source).render(backend=backend)

    assert result == "[]note-a"
    assert backend.request_count == 1
    assert backend.batches == [["a"]]


def test_block_without_demands_does_not_call_backend() -> None:
    backend = FakeNoteBackend()
    source = (
        "{% batch backend.fetch as note %}"
        "{% if false %}{{ note('x') }}{% endif %}"
        "{% endbatch %}"
    )
    result = make_env().from_string(source).render(backend=backend)

    assert result == ""
    assert backend.request_count == 0
    assert backend.batches == []


def test_repeated_access_fetches_once_and_empty_loop_skips_backend() -> None:
    backend = FakeNoteBackend()
    repeated = (
        "{% batch backend.fetch as note %}"
        "{{ note('a') }}{{ note('a') }}{{ note('b') }}"
        "{% endbatch %}"
    )
    result = make_env().from_string(repeated).render(backend=backend)
    assert result == "note-anote-anote-b"
    assert backend.batches == [["a", "b"]]

    backend = FakeNoteBackend()
    empty_loop = (
        "{% batch backend.fetch as note %}"
        "{% for key in [] %}{{ note(key) }}{% else %}empty{% endfor %}"
        "{% endbatch %}"
    )
    assert make_env().from_string(empty_loop).render(backend=backend) == "empty"
    assert backend.request_count == 0


def test_set_then_output_serves_fetched_value() -> None:
    backend = FakeNoteBackend()
    source = (
        "{% batch backend.fetch as note %}"
        "{% set value = note('a') %}{{ value }}"
        "{% endbatch %}"
    )
    result = make_env().from_string(source).render(backend=backend)
    assert result == "note-a"
    assert backend.batches == [["a"]]


def test_include_merges_into_the_enclosing_batch() -> None:
    backend = FakeNoteBackend()
    env = Environment(
        loader=DictLoader(
            {
                "main": (
                    "{% batch backend.fetch as note %}"
                    "<{% include 'partial' %}>"
                    "{{ note('c') }}"
                    "{% endbatch %}"
                ),
                "partial": (
                    "{% for clause in clauses %}"
                    "{{ note(clause.note_id) }}"
                    "{% endfor %}"
                ),
            }
        ),
        extensions=[BatchExtension],
    )
    result = env.get_template("main").render(backend=backend, clauses=CLAUSES)

    assert result == "<note-anote-anote-bnote-c>note-c"
    assert backend.request_count == 1
    assert backend.batches == [["a", "b", "c"]]


def test_nested_batches_are_independent() -> None:
    outer = FakeNoteBackend(data={"k": "outer"})
    inner = FakeNoteBackend(data={"k": "inner"})
    source = (
        "{% batch outer.fetch as get_outer %}"
        "{{ get_outer('k') }}"
        "{% batch inner.fetch as get_inner %}"
        "{{ get_inner('k') }}"
        "{% endbatch %}"
        "{% endbatch %}"
    )
    result = make_env().from_string(source).render(outer=outer, inner=inner)

    assert result == "outerinner"
    assert outer.batches == [["k"]]
    assert inner.batches == [["k"]]


def test_deeply_nested_batches_keep_separate_loaders() -> None:
    backends = {
        name: FakeNoteBackend(data={1: "note-a", 2: "note-b", 3: "note-c"})
        for name in ("a", "b", "c")
    }
    source = (
        "{% batch backends.a.fetch as x %}{{ x(1) }}"
        "{% batch backends.b.fetch as y %}{{ y(2) }}"
        "{% batch backends.c.fetch as z %}{{ z(3) }}{% endbatch %}"
        "{% endbatch %}"
        "{% endbatch %}"
    )
    result = make_env().from_string(source).render(backends=backends)

    assert result == "note-anote-bnote-c"
    assert backends["a"].batches == [[1]]
    assert backends["b"].batches == [[2]]
    assert backends["c"].batches == [[3]]
    assert all(b.request_count == 1 for b in backends.values())


def test_backend_error_returns_to_triggering_expression() -> None:
    backend = FakeNoteBackend(fail_keys=["b"])
    source = (
        "{% batch backend.fetch as note %}\n"
        "{{ note('a') }}\n"
        "{{ note('b') }}\n"
        "{% endbatch %}"
    )
    with pytest.raises(RuntimeError, match="backend failed for 'b'"):
        make_env().from_string(source).render(backend=backend)

    # The backend was still only contacted once for the whole batch.
    assert backend.request_count == 1


def test_missing_key_raises_from_accessor() -> None:
    backend = FakeNoteBackend()
    source = "{% batch backend.fetch as note %}{{ note('missing') }}{% endbatch %}"
    with pytest.raises(KeyError):
        make_env().from_string(source).render(backend=backend)


def test_truth_test_during_collection_is_rejected() -> None:
    backend = FakeNoteBackend()
    source = (
        "{% batch backend.fetch as note %}"
        "{% if note('a') %}yes{% endif %}"
        "{% endbatch %}"
    )
    with pytest.raises(TemplateRuntimeError, match="truth value"):
        make_env().from_string(source).render(backend=backend)


def test_accessor_outside_batch_fails() -> None:
    env = make_env()
    # Accessing through a rendered template without an enclosing batch block.
    source = "{{ _batch_accessor('x') }}"
    with pytest.raises(TemplateRuntimeError, match="outside of its batch"):
        env.from_string(source).render()


def test_syntax_requires_endbatch() -> None:
    with pytest.raises(TemplateSyntaxError):
        make_env().from_string(
            "{% batch backend.fetch as note %}{{ note('a') }}"
        )


def test_cancellation_reclaims_remaining_reads(run_async_fn: t.Any) -> None:
    if run_async_fn.__name__ != "_asyncio_run":
        pytest.skip("cancellation model differs under trio")

    started = asyncio.Event()
    release = asyncio.Event()
    seen_keys: list[t.Any] = []
    request_count = 0

    async def slow_fetch(keys: t.Iterable[t.Any]) -> dict[t.Any, t.Any]:
        nonlocal request_count
        request_count += 1
        seen_keys.extend(keys)
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            release.set()
            raise
        return {key: f"v{key}" for key in keys}

    env = make_env(enable_async=True)
    source = (
        "{% batch fetch as note %}"
        "{% for key in [1, 2, 3, 4] %}{{ note(key) }}{% endfor %}"
        "{% endbatch %}"
    )
    template = env.from_string(source)

    async def scenario() -> None:
        task = asyncio.create_task(template.render_async(fetch=slow_fetch))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run_async_fn(scenario)
    # One in-flight batch request existed; it was cancelled and no follow-up
    # request was ever started.
    assert request_count == 1
    assert seen_keys == [1, 2, 3, 4]


def test_cancellation_during_collection_starts_no_request(
    run_async_fn: t.Any,
) -> None:
    if run_async_fn.__name__ != "_asyncio_run":
        pytest.skip("cancellation model differs under trio")

    request_count = 0
    gate = asyncio.Event()

    async def fetch(keys: t.Iterable[t.Any]) -> dict[t.Any, t.Any]:
        nonlocal request_count
        request_count += 1
        return {key: f"v{key}" for key in keys}

    async def wait_forever() -> None:
        await gate.wait()

    env = make_env(enable_async=True)
    source = (
        "{% batch fetch as note %}"
        "{{ note(1) }}{{ wait_forever() }}{{ note(2) }}"
        "{% endbatch %}"
    )
    template = env.from_string(source)

    async def scenario() -> None:
        task = asyncio.create_task(
            template.render_async(fetch=fetch, wait_forever=wait_forever)
        )
        await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run_async_fn(scenario)
    # Cancelled while still collecting demands, before the single request.
    assert request_count == 0


def test_sync_loader_works_in_async_environment(run_async_fn: t.Any) -> None:
    backend = FakeNoteBackend()
    env = make_env(enable_async=True)
    template = env.from_string(LOOP_SOURCE)

    async def render() -> str:
        return await template.render_async(backend=backend, clauses=CLAUSES)

    result = run_async_fn(render)
    assert result == "1:note-a;2:note-a;3:note-b;4:note-c;"
    assert backend.request_count == 1
