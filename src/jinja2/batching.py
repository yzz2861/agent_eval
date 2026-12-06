"""Explicit batching of identical business reads while rendering.

The :class:`BatchExtension` adds a ``batch`` block that merges repeated
calls to the same lookup callable into a single batched call.  The block is
rendered in two passes:

1. A *demand pass* executes the same template code without producing output.
   Every key passed to the block's lookup accessor is recorded.  Reads only
   happen for branches that are actually entered.
2. The unique keys are handed to the backend loader in one request and the
   block is rendered again, this time serving each accessor call from the
   fetched mapping.

Because both passes execute the statements in order, the rendered output keeps
the original ordering.  Exceptions raised from an accessor expression are
raised again from that same expression during the rendering pass, so the
template traceback still points at the triggering line.
"""

from __future__ import annotations

import typing as t
from concurrent.futures import CancelledError
from contextvars import ContextVar

from . import nodes
from .async_utils import auto_await
from .async_utils import async_variant
from .exceptions import TemplateRuntimeError
from .ext import Extension
from .runtime import Context
from .utils import pass_context

if t.TYPE_CHECKING:
    from .environment import Environment
    from .parser import Parser

K = t.TypeVar("K")
V = t.TypeVar("V")

#: Control-flow exceptions must never be captured as per-key batch errors.
_PASSTHROUGH_EXCEPTIONS = (CancelledError, SystemExit, KeyboardInterrupt)

#: State of the innermost active ``batch`` block.  A context variable is used
#: so that the state follows ``include`` and other rendering calls without
#: having to be passed explicitly through every compiled frame.
_current_state: ContextVar["_BatchState[t.Any, t.Any] | None"] = ContextVar(
    "jinja_batch_state", default=None
)

#: Returned by accessor calls during the demand pass.  It only has to survive
#: being passed around and printed; evaluating it further is a programming
#: error and is reported as such rather than silently producing junk data.
class _PendingValue:
    __slots__ = ("key",)

    def __init__(self, key: t.Any) -> None:
        self.key = key

    def __str__(self) -> str:
        return ""

    def __html__(self) -> str:
        return ""

    def __repr__(self) -> str:
        return f"_PendingValue(key={self.key!r})"

    def _fail(self, operation: str) -> t.NoReturn:
        raise TemplateRuntimeError(
            f"cannot {operation} a batched value while its batch is still"
            " being collected; read it again outside of an expression that"
            " needs the value during collection"
        )

    def __getattr__(self, name: str) -> t.Any:
        self._fail(f"access attribute {name!r} of")

    def __iter__(self) -> t.NoReturn:
        self._fail("iterate")

    def __bool__(self) -> t.NoReturn:
        self._fail("test the truth value of")


class _BatchState(t.Generic[K, V]):
    """Holds the demands and, after fetching, their resolved values."""

    __slots__ = ("keys", "values", "errors", "collecting", "suppressed")

    def __init__(self) -> None:
        self.keys: list[K] = []
        self.values: dict[K, V] = {}
        self.errors: dict[K, BaseException] = {}
        self.collecting = True
        # Greater than zero while a nested batch block is being skipped during
        # an outer collection pass, so its accessor calls record nothing.
        self.suppressed = 0

    def demand(self, key: K) -> t.Any:
        if self.suppressed:
            return _PendingValue(key)
        if self.collecting:
            if key not in self.keys:
                self.keys.append(key)
            return _PendingValue(key)
        error = self.errors.get(key)
        if error is not None:
            raise error
        return self.values[key]


@pass_context
def _batch_accessor(_context: Context, key: t.Any) -> t.Any:
    state = _current_state.get()
    if state is None:
        raise TemplateRuntimeError(
            "a batched lookup was called outside of its batch block"
        )
    return state.demand(key)


class BatchExtension(Extension):
    """Merge repeated lookup calls inside a block into one batched request.

    .. code-block:: html+jinja

        {% batch fetch_notes as note %}
        {% for clause in clauses %}
          <p>{{ clause.id }}: {{ note(clause.note_id) }}</p>
        {% endfor %}
        {% endbatch %}

    ``fetch_notes`` is a template callable taking an iterable of keys and
    returning a mapping of key to value.  All distinct keys requested while
    rendering the block are collected first and passed to it in one call.
    The same callable may be a coroutine function or return an awaitable when
    rendering with an async environment.
    """

    tags = {"batch"}

    def __init__(self, environment: Environment) -> None:
        super().__init__(environment)
        environment.globals.setdefault("_batch_accessor", _batch_accessor)

    def parse(self, parser: "Parser") -> nodes.Node:
        lineno = next(parser.stream).lineno
        loader_expr = parser.parse_expression()
        parser.stream.expect("name:as")
        target = parser.parse_assign_target(name_only=True)
        body = parser.parse_statements(("name:endbatch",), drop_needle=True)

        return nodes.With(
            [target],
            [nodes.Name("_batch_accessor", "load", lineno=lineno)],
            [
                nodes.CallBlock(
                    nodes.Call(
                        self.call_method(
                            "_run_batch",
                            [nodes.ContextReference(), loader_expr],
                            lineno=lineno,
                        ),
                        [],
                        [],
                        None,
                        None,
                        lineno=lineno,
                    ),
                    [],
                    [],
                    body,
                    lineno=lineno,
                )
            ],
            lineno=lineno,
        )

    def _run_batch_sync(
        self,
        context: Context,
        loader: t.Callable[[t.Iterable[K]], t.Mapping[K, V]],
    ) -> t.Callable[[t.Callable[[], str]], str]:
        def run(caller: t.Callable[[], str]) -> str:
            # While an outer batch is still collecting, this nested block is
            # skipped entirely. Its keys belong to its own loader and are
            # collected when this block runs during the outer render pass.
            outer = _current_state.get()
            if outer is not None and outer.collecting:
                outer.suppressed += 1
                try:
                    caller()
                finally:
                    outer.suppressed -= 1
                return ""
            state: _BatchState[K, V] = _BatchState()
            token = _current_state.set(state)
            try:
                # Demand pass: run the body once to discover every key that
                # an actually entered branch asks for. Output is discarded.
                caller()
                state.collecting = False
                if state.keys:
                    try:
                        result = t.cast(
                            t.Mapping[K, V], context.call(loader, state.keys)
                        )
                    except BaseException as error:  # noqa: BLE001
                        # Re-raise from each triggering expression during the
                        # render pass so the template traceback points at the
                        # accessor call that asked for the failing data.
                        if isinstance(error, _PASSTHROUGH_EXCEPTIONS):
                            raise
                        state.errors = {key: error for key in state.keys}
                    else:
                        state.values = dict(result)
                # Render pass: replay the body serving values from the batch.
                return caller()
            finally:
                _current_state.reset(token)

        return run

    @async_variant(_run_batch_sync)
    async def _run_batch(
        self,
        context: Context,
        loader: t.Callable[
            [t.Iterable[K]], t.Union[t.Awaitable[t.Mapping[K, V]], t.Mapping[K, V]]
        ],
    ) -> t.Callable[
        [t.Callable[[], t.Union[str, t.Awaitable[str]]]], t.Awaitable[str]
    ]:
        async def run(
            caller: t.Callable[[], t.Union[str, t.Awaitable[str]]],
        ) -> str:
            outer = _current_state.get()
            if outer is not None and outer.collecting:
                outer.suppressed += 1
                try:
                    await auto_await(caller())
                finally:
                    outer.suppressed -= 1
                return ""
            state: _BatchState[K, V] = _BatchState()
            token = _current_state.set(state)
            try:
                # If rendering is cancelled during either pass, the token is
                # restored by the ``finally`` block and no further loader
                # read starts, so every remaining read is reclaimed.
                await auto_await(caller())
                state.collecting = False
                if state.keys:
                    try:
                        result = t.cast(
                            t.Mapping[K, V],
                            await auto_await(context.call(loader, state.keys)),
                        )
                    except BaseException as error:  # noqa: BLE001
                        if isinstance(error, _PASSTHROUGH_EXCEPTIONS):
                            raise
                        state.errors = {key: error for key in state.keys}
                    else:
                        state.values = dict(result)
                return await auto_await(caller())
            finally:
                _current_state.reset(token)

        return run
