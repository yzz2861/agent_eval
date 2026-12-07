"""Lazy module objects for opt-in deferred template module execution.

The regular module path consumes a template's root generator while the
:class:`~jinja2.environment.TemplateModule` is created.  The lazy objects
in this module keep the compiled root generator suspended until an exported
name is requested.  The generated code is otherwise unchanged, so template
semantics and tracebacks continue to come from the normal compiler.
"""

from __future__ import annotations

import typing as t
from collections.abc import AsyncIterator
from collections.abc import Iterator

from markupsafe import Markup

from .utils import concat
from .utils import missing

if t.TYPE_CHECKING:
    from .environment import Template
    from .runtime import Context


class _LazyModuleBase:
    """Shared state for synchronous and asynchronous lazy modules."""

    _template: Template
    _context: Context
    _exports: tuple[str, ...]
    _materialized: dict[str, t.Any]
    _body_parts: list[t.Any]
    _exhausted: bool
    __name__: str | None

    def __init__(self, template: Template, context: Context) -> None:
        self._template = template
        self._context = context
        self._exports = tuple(template.lazy_exports)
        self._materialized = {}
        self._body_parts = []
        self._exhausted = False
        self.__name__ = template.name

    @property
    def exports(self) -> tuple[str, ...]:
        """Names recorded by the compiler as possible module exports."""
        return self._exports

    def _cache_value(self, name: str, value: t.Any) -> t.Any:
        self._materialized[name] = value
        self.__dict__[name] = value
        return value

    def _cached_value(self, name: str) -> t.Any | None:
        if name in self.__dict__:
            return self.__dict__[name]
        if name in self._materialized:
            return self._materialized[name]
        if name in self._context.vars:
            return self._cache_value(name, self._context.vars[name])
        return None

    def _missing_export(self, name: str) -> AttributeError:
        return AttributeError(
            f"template module {self.__name__!r} has no exported name {name!r}"
        )

    def __repr__(self) -> str:
        if self.__name__ is None:
            name = f"memory:{id(self):x}"
        else:
            name = repr(self.__name__)
        return f"<{type(self).__name__} {name}>"

    def __dir__(self) -> list[str]:
        return sorted(
            set(self._exports)
            | {name for name in self.__dict__ if not name.startswith("_")}
        )


class LazyTemplateModule(_LazyModuleBase):
    """A template module whose root generator advances only when needed.

    Accessing an exported macro or variable advances the normal compiled
    root until that name has been assigned.  Earlier top-level statements
    therefore run in source order, but statements after the requested
    definition remain unexecuted.  Rendering the module itself consumes the
    rest of the root, matching :class:`~jinja2.environment.TemplateModule`.
    """

    _generator: Iterator[str]

    def __init__(self, template: Template, context: Context) -> None:
        super().__init__(template, context)
        self._generator = template.root_render_func(context)

    def _consume_until(self, name: str | None) -> t.Any:
        while True:
            try:
                event = next(self._generator)
            except StopIteration:
                self._exhausted = True
                break

            self._body_parts.append(event)
            if name is not None and name in self._context.vars:
                return self._cache_value(name, self._context.vars[name])

        if name is not None and name in self._context.vars:
            return self._cache_value(name, self._context.vars[name])

        if name is not None:
            raise self._missing_export(name)
        return None

    def _materialize(self, name: str) -> t.Any:
        cached = self._cached_value(name)
        if cached is not None or name in self.__dict__:
            return cached

        if name not in self._exports:
            raise self._missing_export(name)

        return self._consume_until(name)

    def __getattr__(self, name: str) -> t.Any:
        if name.startswith("__"):
            raise AttributeError(name)

        try:
            return self._materialize(name)
        except AttributeError as exc:
            if exc is self._missing_export(name):
                raise self._missing_export(name) from None
            raise

    @property
    def _body_stream(self) -> list[t.Any]:
        if not self._exhausted:
            self._consume_until(None)
        return self._body_parts

    def __str__(self) -> str:
        return concat(self._body_stream)

    def __html__(self) -> Markup:
        return Markup(concat(self._body_stream))


class AsyncLazyTemplateModule(_LazyModuleBase):
    """Async counterpart of :class:`LazyTemplateModule`.

    Ordinary attribute access returns a coroutine because the caller may be
    inside an async template expression.  Named imports generated by Jinja
    use :meth:`_jinja_lazy_get` so the compiler can await materialization
    before binding the imported name.
    """

    _generator: AsyncIterator[str]

    def __init__(self, template: Template, context: Context) -> None:
        super().__init__(template, context)
        self._generator = template.root_render_func(context)

    async def _consume_until(self, name: str | None) -> t.Any:
        while True:
            try:
                event = await self._generator.__anext__()
            except StopAsyncIteration:
                self._exhausted = True
                break

            self._body_parts.append(event)
            if name is not None and name in self._context.vars:
                return self._cache_value(name, self._context.vars[name])

        if name is not None and name in self._context.vars:
            return self._cache_value(name, self._context.vars[name])

        if name is not None:
            raise self._missing_export(name)
        return None

    async def _materialize(self, name: str) -> t.Any:
        cached = self._cached_value(name)
        if cached is not None or name in self.__dict__:
            return cached

        if name not in self._exports:
            raise self._missing_export(name)

        return await self._consume_until(name)

    async def _jinja_lazy_get(self, name: str) -> t.Any:
        try:
            return await self._materialize(name)
        except AttributeError:
            return missing

    async def _jinja_body_stream(self) -> list[t.Any]:
        if not self._exhausted:
            await self._consume_until(None)
        return self._body_parts

    def __getattr__(self, name: str) -> t.Any:
        if name.startswith("__"):
            raise AttributeError(name)

        if name in self._exports:
            return self._materialize(name)

        raise self._missing_export(name)

    def __str__(self) -> str:
        raise RuntimeError(
            "Async lazy template modules cannot be stringified synchronously; "
            "await _jinja_body_stream() to render the complete module body."
        )

    def __html__(self) -> Markup:
        raise RuntimeError(
            "Async lazy template modules cannot be rendered synchronously; "
            "await _jinja_body_stream() to render the complete module body."
        )
