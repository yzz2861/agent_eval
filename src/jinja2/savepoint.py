"""Explicit block savepoints with a stable fallback route.

This module provides a small streaming coordinator for the operational
problem of replacing a rendered template fragment while a template is being
updated.  A candidate explicit block is pulled through a byte budget.  Output
inside the budget remains private to the savepoint: if the candidate fails
before the budget boundary, its output and context changes are discarded and
a stable block is streamed instead.

Once the budget is crossed, the buffered candidate bytes are released to the
caller and the route is committed.  A later failure is propagated; the stream
never appends output from another template version after bytes from the
candidate have been released.
"""

from __future__ import annotations

import contextlib
import typing as t
from contextlib import aclosing
from dataclasses import dataclass

from .runtime import Context
from .runtime import new_context
from .utils import internalcode
from .utils import Namespace

if t.TYPE_CHECKING:
    import typing_extensions as te

    from .environment import Environment
    from .environment import Template

SyncBlockRenderer = t.Callable[[Context], t.Iterator[str]]
AsyncBlockRenderer = t.Callable[[Context], t.AsyncIterable[str]]


def byte_size(value: str) -> int:
    """Return the UTF-8 byte size used by the output budget."""
    return len(value.encode("utf-8"))


def namespace_attrs(namespace: Namespace) -> dict[str, t.Any]:
    """Return the private attribute mapping of a Namespace object."""
    return object.__getattribute__(namespace, "_Namespace__attrs")


@dataclass
class SavepointEvent:
    """A record of one savepoint transition."""

    kind: str
    route: str
    bytes: int = 0
    total_bytes: int = 0
    message: str | None = None


class ContextSavepoint:
    """Snapshot and restore the runtime scope visible to a block route.

    Jinja block-local assignments are already isolated by the compiled block
    frame.  This transaction additionally covers values reached through the
    active Context, especially caller-provided Namespace objects mutated by
    templates, macros, filters, or pass_context callables.
    """

    def __init__(self, context: Context) -> None:
        self.context = context
        self._vars = dict(context.vars)
        self._parent = dict(context.parent)
        self._exported_vars = set(context.exported_vars)
        self._namespaces: dict[int, tuple[Namespace, dict[str, t.Any]]] = {}

        for value in (*context.vars.values(), *context.parent.values()):
            self._snapshot_namespace(value)

    def _snapshot_namespace(self, value: t.Any) -> None:
        if not isinstance(value, Namespace):
            return

        namespace_id = id(value)
        if namespace_id in self._namespaces:
            return

        attrs = namespace_attrs(value)
        self._namespaces[namespace_id] = (value, dict(attrs))
        for nested in attrs.values():
            self._snapshot_namespace(nested)

    def rollback(self) -> None:
        """Restore the context and all tracked namespace mutations."""
        context = self.context

        context.vars.clear()
        context.vars.update(self._vars)
        context.parent.clear()
        context.parent.update(self._parent)
        context.exported_vars.clear()
        context.exported_vars.update(self._exported_vars)

        for namespace, attrs in self._namespaces.values():
            current = namespace_attrs(namespace)
            current.clear()
            current.update(attrs)

    def commit(self) -> None:
        """Mark the current scope as committed and release snapshots."""
        self._namespaces.clear()


@dataclass
class SavepointOutcome:
    """Metadata for a consumed fallback stream."""

    status: str
    output: str
    emitted_bytes: int
    candidate_bytes: int
    discarded_bytes: int
    fallback_bytes: int
    events: list[SavepointEvent]


class _SavepointState:
    def __init__(
        self,
        context: Context,
        *,
        primary_name: str,
        fallback_name: str,
        defer_bytes: int,
        on_event: t.Callable[[SavepointEvent], None] | None,
    ) -> None:
        if defer_bytes < 0:
            raise ValueError("defer_bytes must be non-negative")

        self.context = context
        self.primary_name = primary_name
        self.fallback_name = fallback_name
        self.defer_bytes = defer_bytes
        self.on_event = on_event
        self.savepoint = ContextSavepoint(context)
        self.events: list[SavepointEvent] = []
        self.status = "created"
        self.error: BaseException | None = None
        self.committed = False
        self.candidate_bytes = 0
        self.buffered_bytes = 0
        self.emitted_bytes = 0
        self.fallback_bytes = 0
        self.discarded_bytes = 0
        self._buffer: list[tuple[str, int]] = []

    def record(
        self,
        kind: str,
        route: str,
        *,
        bytes: int = 0,
        total_bytes: int | None = None,
        message: str | None = None,
    ) -> SavepointEvent:
        event = SavepointEvent(
            kind=kind,
            route=route,
            bytes=bytes,
            total_bytes=self.emitted_bytes if total_bytes is None else total_bytes,
            message=message,
        )
        self.events.append(event)
        if self.on_event is not None:
            self.on_event(event)
        return event

    def take_buffer(self) -> list[tuple[str, int]]:
        pending = self._buffer
        self._buffer = []
        self.buffered_bytes = 0
        return pending

    def restore_template_exception(self) -> t.NoReturn:
        """Rewrite and raise the active Jinja template exception."""
        self.context.environment.handle_exception()
        raise RuntimeError("Jinja exception handler did not raise")  # pragma: no cover


class BlockFallbackStream:
    """Synchronous stream for one explicit block with a fallback block.

    Iterating the stream yields output that may safely be written to the
    caller.  Inspect status and byte counters after iteration to determine
    which route was committed.
    """

    def __init__(
        self,
        context: Context,
        primary: SyncBlockRenderer,
        fallback: SyncBlockRenderer | None = None,
        *,
        block_name: str = "fragment",
        primary_name: str = "primary",
        fallback_name: str = "stable",
        defer_bytes: int = 4096,
        on_event: t.Callable[[SavepointEvent], None] | None = None,
    ) -> None:
        self.block_name = block_name
        self.primary_render = primary
        self.fallback_render = fallback
        self.state = _SavepointState(
            context,
            primary_name=primary_name,
            fallback_name=fallback_name,
            defer_bytes=defer_bytes,
            on_event=on_event,
        )
        self._iterator = self._run()

    @classmethod
    def for_templates(
        cls,
        environment: Environment,
        primary: Template,
        fallback: Template | None = None,
        *,
        block_name: str = "fragment",
        context: Context | None = None,
        context_vars: t.Mapping[str, t.Any] | None = None,
        defer_bytes: int = 4096,
        on_event: t.Callable[[SavepointEvent], None] | None = None,
    ) -> te.Self:
        if block_name not in primary.blocks:
            raise KeyError(f"Template {primary.name!r} has no block {block_name!r}")

        if context is None:
            blocks = dict(primary.blocks)
            if fallback is not None:
                blocks.update(fallback.blocks)
            context = new_context(
                environment,
                primary.name,
                blocks,
                dict(context_vars or {}),
                False,
                environment.globals,
            )

        fallback_render = fallback.blocks[block_name] if fallback is not None else None
        return cls(
            context,
            primary.blocks[block_name],
            fallback_render,
            block_name=block_name,
            primary_name=primary.name or "primary",
            fallback_name=fallback.name if fallback is not None else "stable",
            defer_bytes=defer_bytes,
            on_event=on_event,
        )

    @classmethod
    def from_loader(
        cls,
        environment: Environment,
        primary_name: str,
        fallback_name: str | None = None,
        *,
        block_name: str = "fragment",
        context: Context | None = None,
        context_vars: t.Mapping[str, t.Any] | None = None,
        defer_bytes: int = 4096,
        on_event: t.Callable[[SavepointEvent], None] | None = None,
    ) -> te.Self:
        if environment.loader is None:
            raise TypeError("Environment has no loader")

        primary = environment.get_template(primary_name)
        fallback = (
            environment.get_template(fallback_name)
            if fallback_name is not None
            else None
        )
        return cls.for_templates(
            environment,
            primary,
            fallback,
            block_name=block_name,
            context=context,
            context_vars=context_vars,
            defer_bytes=defer_bytes,
            on_event=on_event,
        )

    @property
    def status(self) -> str:
        return self.state.status

    @property
    def events(self) -> list[SavepointEvent]:
        return self.state.events

    @property
    def emitted_bytes(self) -> int:
        return self.state.emitted_bytes

    def outcome(self, output: str) -> SavepointOutcome:
        return SavepointOutcome(
            status=self.state.status,
            output=output,
            emitted_bytes=self.state.emitted_bytes,
            candidate_bytes=self.state.candidate_bytes,
            discarded_bytes=self.state.discarded_bytes,
            fallback_bytes=self.state.fallback_bytes,
            events=list(self.state.events),
        )

    def dump(
        self,
        fp: t.IO[t.Any],
        encoding: str | None = None,
        errors: str = "strict",
    ) -> None:
        for chunk in self:
            if encoding is None:
                fp.write(chunk)
            else:
                fp.write(chunk.encode(encoding, errors))

    def __iter__(self) -> te.Self:
        return self

    @internalcode
    def __next__(self) -> str:
        return next(self._iterator)

    @internalcode
    def _run(self) -> t.Iterator[str]:
        state = self.state
        state.status = "running"
        primary_iterator = iter(self.primary_render(state.context))

        try:
            with contextlib.closing(primary_iterator):
                for chunk in primary_iterator:
                    chunk_bytes = byte_size(chunk)
                    state.candidate_bytes += chunk_bytes

                    if state.committed:
                        state.emitted_bytes += chunk_bytes
                        yield chunk
                        continue

                    state._buffer.append((chunk, chunk_bytes))
                    state.buffered_bytes += chunk_bytes
                    if state.buffered_bytes < state.defer_bytes:
                        continue

                    state.committed = True
                    state.savepoint.commit()
                    state.record(
                        "budget_commit",
                        state.primary_name,
                        bytes=state.buffered_bytes,
                        total_bytes=state.candidate_bytes,
                        message="defer budget boundary reached",
                    )

                    for buffered_chunk, buffered_bytes in state.take_buffer():
                        state.emitted_bytes += buffered_bytes
                        yield buffered_chunk

            if not state.committed:
                state.committed = True
                state.savepoint.commit()
                for buffered_chunk, buffered_bytes in state.take_buffer():
                    state.emitted_bytes += buffered_bytes
                    yield buffered_chunk

            state.status = "primary_committed"
            state.record(
                "primary_complete",
                state.primary_name,
                bytes=state.candidate_bytes,
                total_bytes=state.emitted_bytes,
            )
        except Exception as exc:
            state.error = exc

            if state.committed:
                state.status = "failed_after_commit"
                state.record(
                    "failure_after_commit",
                    state.primary_name,
                    bytes=state.candidate_bytes,
                    message=str(exc),
                )
                state.restore_template_exception()

            state.discarded_bytes = state.buffered_bytes
            state.take_buffer()
            state.savepoint.rollback()
            state.record(
                "rollback",
                state.primary_name,
                bytes=state.discarded_bytes,
                total_bytes=state.candidate_bytes,
                message=str(exc),
            )

            if self.fallback_render is None:
                state.status = "failed_before_commit"
                state.restore_template_exception()

            state.status = "fallback_running"
            state.record("fallback_start", state.fallback_name)

            try:
                fallback_iterator = iter(self.fallback_render(state.context))
                with contextlib.closing(fallback_iterator):
                    for chunk in fallback_iterator:
                        chunk_bytes = byte_size(chunk)
                        state.fallback_bytes += chunk_bytes
                        state.emitted_bytes += chunk_bytes
                        yield chunk
            except Exception as fallback_exc:
                state.error = fallback_exc
                state.status = "fallback_failed"
                state.record(
                    "fallback_error",
                    state.fallback_name,
                    bytes=state.fallback_bytes,
                    message=str(fallback_exc),
                )
                state.restore_template_exception()

            state.status = "fallback_complete"
            state.record(
                "fallback_complete",
                state.fallback_name,
                bytes=state.fallback_bytes,
                total_bytes=state.emitted_bytes,
            )


class AsyncBlockFallbackStream:
    """Async counterpart of BlockFallbackStream."""

    def __init__(
        self,
        context: Context,
        primary: AsyncBlockRenderer,
        fallback: AsyncBlockRenderer | None = None,
        *,
        block_name: str = "fragment",
        primary_name: str = "primary",
        fallback_name: str = "stable",
        defer_bytes: int = 4096,
        on_event: t.Callable[[SavepointEvent], None] | None = None,
    ) -> None:
        self.block_name = block_name
        self.primary_render = primary
        self.fallback_render = fallback
        self.state = _SavepointState(
            context,
            primary_name=primary_name,
            fallback_name=fallback_name,
            defer_bytes=defer_bytes,
            on_event=on_event,
        )
        self._iterator = self._run()

    @classmethod
    def for_templates(
        cls,
        environment: Environment,
        primary: Template,
        fallback: Template | None = None,
        *,
        block_name: str = "fragment",
        context: Context | None = None,
        context_vars: t.Mapping[str, t.Any] | None = None,
        defer_bytes: int = 4096,
        on_event: t.Callable[[SavepointEvent], None] | None = None,
    ) -> te.Self:
        if block_name not in primary.blocks:
            raise KeyError(f"Template {primary.name!r} has no block {block_name!r}")

        if context is None:
            blocks = dict(primary.blocks)
            if fallback is not None:
                blocks.update(fallback.blocks)
            context = new_context(
                environment,
                primary.name,
                blocks,
                dict(context_vars or {}),
                False,
                environment.globals,
            )

        fallback_render = fallback.blocks[block_name] if fallback is not None else None
        return cls(
            context,
            primary.blocks[block_name],  # type: ignore[arg-type]
            fallback_render,  # type: ignore[arg-type]
            block_name=block_name,
            primary_name=primary.name or "primary",
            fallback_name=fallback.name if fallback is not None else "stable",
            defer_bytes=defer_bytes,
            on_event=on_event,
        )

    @classmethod
    def from_loader(
        cls,
        environment: Environment,
        primary_name: str,
        fallback_name: str | None = None,
        *,
        block_name: str = "fragment",
        context: Context | None = None,
        context_vars: t.Mapping[str, t.Any] | None = None,
        defer_bytes: int = 4096,
        on_event: t.Callable[[SavepointEvent], None] | None = None,
    ) -> te.Self:
        if environment.loader is None:
            raise TypeError("Environment has no loader")

        primary = environment.get_template(primary_name)
        fallback = (
            environment.get_template(fallback_name)
            if fallback_name is not None
            else None
        )
        return cls.for_templates(
            environment,
            primary,
            fallback,
            block_name=block_name,
            context=context,
            context_vars=context_vars,
            defer_bytes=defer_bytes,
            on_event=on_event,
        )

    @property
    def status(self) -> str:
        return self.state.status

    @property
    def events(self) -> list[SavepointEvent]:
        return self.state.events

    @property
    def emitted_bytes(self) -> int:
        return self.state.emitted_bytes

    def outcome(self, output: str) -> SavepointOutcome:
        return SavepointOutcome(
            status=self.state.status,
            output=output,
            emitted_bytes=self.state.emitted_bytes,
            candidate_bytes=self.state.candidate_bytes,
            discarded_bytes=self.state.discarded_bytes,
            fallback_bytes=self.state.fallback_bytes,
            events=list(self.state.events),
        )

    def __aiter__(self) -> te.Self:
        return self

    @internalcode
    async def __anext__(self) -> str:
        return await self._iterator.__anext__()

    @internalcode
    async def _run(self) -> t.AsyncIterator[str]:
        state = self.state
        state.status = "running"
        primary_iterator = self.primary_render(state.context)

        try:
            async with aclosing(primary_iterator):
                async for chunk in primary_iterator:
                    chunk_bytes = byte_size(chunk)
                    state.candidate_bytes += chunk_bytes

                    if state.committed:
                        state.emitted_bytes += chunk_bytes
                        yield chunk
                        continue

                    state._buffer.append((chunk, chunk_bytes))
                    state.buffered_bytes += chunk_bytes
                    if state.buffered_bytes < state.defer_bytes:
                        continue

                    state.committed = True
                    state.savepoint.commit()
                    state.record(
                        "budget_commit",
                        state.primary_name,
                        bytes=state.buffered_bytes,
                        total_bytes=state.candidate_bytes,
                        message="defer budget boundary reached",
                    )

                    for buffered_chunk, buffered_bytes in state.take_buffer():
                        state.emitted_bytes += buffered_bytes
                        yield buffered_chunk

            if not state.committed:
                state.committed = True
                state.savepoint.commit()
                for buffered_chunk, buffered_bytes in state.take_buffer():
                    state.emitted_bytes += buffered_bytes
                    yield buffered_chunk

            state.status = "primary_committed"
            state.record(
                "primary_complete",
                state.primary_name,
                bytes=state.candidate_bytes,
                total_bytes=state.emitted_bytes,
            )
        except Exception as exc:
            state.error = exc

            if state.committed:
                state.status = "failed_after_commit"
                state.record(
                    "failure_after_commit",
                    state.primary_name,
                    bytes=state.candidate_bytes,
                    message=str(exc),
                )
                state.restore_template_exception()

            state.discarded_bytes = state.buffered_bytes
            state.take_buffer()
            state.savepoint.rollback()
            state.record(
                "rollback",
                state.primary_name,
                bytes=state.discarded_bytes,
                total_bytes=state.candidate_bytes,
                message=str(exc),
            )

            if self.fallback_render is None:
                state.status = "failed_before_commit"
                state.restore_template_exception()

            state.status = "fallback_running"
            state.record("fallback_start", state.fallback_name)

            try:
                fallback_iterator = self.fallback_render(state.context)
                async with aclosing(fallback_iterator):
                    async for chunk in fallback_iterator:
                        chunk_bytes = byte_size(chunk)
                        state.fallback_bytes += chunk_bytes
                        state.emitted_bytes += chunk_bytes
                        yield chunk
            except Exception as fallback_exc:
                state.error = fallback_exc
                state.status = "fallback_failed"
                state.record(
                    "fallback_error",
                    state.fallback_name,
                    bytes=state.fallback_bytes,
                    message=str(fallback_exc),
                )
                state.restore_template_exception()

            state.status = "fallback_complete"
            state.record(
                "fallback_complete",
                state.fallback_name,
                bytes=state.fallback_bytes,
                total_bytes=state.emitted_bytes,
            )


def block_fallback_stream(
    environment: Environment,
    primary_name: str,
    fallback_name: str | None = None,
    *,
    block_name: str = "fragment",
    context: Context | None = None,
    context_vars: t.Mapping[str, t.Any] | None = None,
    defer_bytes: int = 4096,
    on_event: t.Callable[[SavepointEvent], None] | None = None,
) -> BlockFallbackStream:
    """Create a synchronous BlockFallbackStream from a loader."""
    return BlockFallbackStream.from_loader(
        environment,
        primary_name,
        fallback_name,
        block_name=block_name,
        context=context,
        context_vars=context_vars,
        defer_bytes=defer_bytes,
        on_event=on_event,
    )


def async_block_fallback_stream(
    environment: Environment,
    primary_name: str,
    fallback_name: str | None = None,
    *,
    block_name: str = "fragment",
    context: Context | None = None,
    context_vars: t.Mapping[str, t.Any] | None = None,
    defer_bytes: int = 4096,
    on_event: t.Callable[[SavepointEvent], None] | None = None,
) -> AsyncBlockFallbackStream:
    """Create an async BlockFallbackStream from a loader."""
    return AsyncBlockFallbackStream.from_loader(
        environment,
        primary_name,
        fallback_name,
        block_name=block_name,
        context=context,
        context_vars=context_vars,
        defer_bytes=defer_bytes,
        on_event=on_event,
    )
