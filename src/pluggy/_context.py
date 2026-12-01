"""Context-local views over a plugin manager's hook implementations."""

from __future__ import annotations

from contextvars import ContextVar
from contextvars import Token
from typing import Any
from typing import Final
from typing import TYPE_CHECKING

from ._caller import _insert_hookimpl
from ._impl import HookImpl


if TYPE_CHECKING:
    from collections.abc import Mapping
    from collections.abc import Sequence


class HookView:
    """A context-local and task-local view of one manager's hook chain.

    The view is created by PluginManager.hook_view and entered with a with
    statement.  While active, hook calls use the visible implementations from
    the surrounding scope, with the plugins named in hide_plugins removed and
    the checked implementations in additions merged into the chain.

    The manager's formal registry and the persistent HookCaller lists are never
    modified.  The active scope stack is stored in a ContextVar, so an asyncio
    task or a nested context sees only its own scope stack.
    """

    __slots__ = (
        "_additions",
        "_hide_plugin_names",
        "_hook_names",
        "_manager",
        "_stack_token",
        "_stack_var",
    )

    def __init__(
        self,
        manager: Any,
        stack_var: ContextVar[tuple[HookView, ...]],
        *,
        hide_plugin_names: frozenset[str],
        hook_names: frozenset[str] | None,
        additions: Mapping[str, Sequence[HookImpl]],
    ) -> None:
        self._manager: Final = manager
        self._stack_var: Final = stack_var
        self._hide_plugin_names: Final = hide_plugin_names
        self._hook_names: Final = hook_names
        self._additions: Final = {
            hook_name: tuple(hookimpls) for hook_name, hookimpls in additions.items()
        }
        self._stack_token: Token[tuple[HookView, ...]] | None = None

    @property
    def hidden_plugin_names(self) -> frozenset[str]:
        """Return plugin names hidden by this scope layer."""
        return self._hide_plugin_names

    @property
    def hook_names(self) -> frozenset[str] | None:
        """Return affected hook names, or None when every hook is affected."""
        return self._hook_names

    @property
    def known_plugin_names(self) -> frozenset[str]:
        """Return names used by this layer's hidden and added plugins."""
        names = set(self._hide_plugin_names)
        for hookimpls in self._additions.values():
            names.update(hookimpl.plugin_name for hookimpl in hookimpls)
        return frozenset(names)

    def __enter__(self) -> HookView:
        if self._stack_token is not None:
            raise RuntimeError("HookView instances cannot be entered twice")
        self._stack_token = self._stack_var.set((*self._stack_var.get(), self))
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: object,
    ) -> None:
        if self._stack_token is None:
            raise RuntimeError("HookView is not active")
        self._stack_var.reset(self._stack_token)
        self._stack_token = None

    async def __aenter__(self) -> HookView:
        return self.__enter__()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: object,
    ) -> None:
        self.__exit__(exc_type, exc, traceback)

    def applies_to(self, hook_name: str) -> bool:
        """Return whether this layer changes the named hook."""
        return self._hook_names is None or hook_name in self._hook_names

    def apply(self, hook_name: str, hookimpls: Sequence[HookImpl]) -> list[HookImpl]:
        """Return the ordered chain visible for the named hook."""
        if not self.applies_to(hook_name):
            return list(hookimpls)

        visible = [
            hookimpl
            for hookimpl in hookimpls
            if hookimpl.plugin_name not in self._hide_plugin_names
        ]
        for hookimpl in self._additions.get(hook_name, ()):
            _insert_hookimpl(visible, hookimpl)
        return visible

    def get_hookimpls(self, hook_name: str) -> list[HookImpl]:
        """Return the complete effective chain for the named hook."""
        hook = getattr(self._manager.hook, hook_name, None)
        if hook is None:
            return []
        hookimpls = hook.get_hookimpls()
        for view in self._stack_var.get():
            if view._manager is self._manager:
                hookimpls = view.apply(hook_name, hookimpls)
        return hookimpls
