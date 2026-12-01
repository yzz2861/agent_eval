from __future__ import annotations

from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
import inspect
import types
from typing import Any
from typing import cast
from typing import Final
from typing import TYPE_CHECKING
from typing import TypeAlias
import warnings

from . import _tracing
from ._callers import _multicall
from ._compat import DistFacade
from ._hooks import _HookImplFunction
from ._hooks import _Namespace
from ._hooks import _Plugin
from ._hooks import _SubsetHookCaller
from ._hooks import HookCaller
from ._hooks import HookImpl
from ._hooks import HookimplOpts
from ._hooks import HookRelay
from ._hooks import HookspecOpts
from ._hooks import normalize_hookimpl_opts
from ._result import Result


if TYPE_CHECKING:
    import importlib.metadata


_BeforeTrace: TypeAlias = Callable[[str, Sequence[HookImpl], Mapping[str, Any]], None]
_AfterTrace: TypeAlias = Callable[
    [Result[Any], str, Sequence[HookImpl], Mapping[str, Any]], None
]


def _warn_for_function(warning: Warning, function: Callable[..., object]) -> None:
    func = cast(types.FunctionType, function)
    warnings.warn_explicit(
        warning,
        type(warning),
        lineno=func.__code__.co_firstlineno,
        filename=func.__code__.co_filename,
    )


_ABSENT: Final = object()


def _instance_dict(obj: object) -> dict[str, Any]:
    """Return ``obj``'s own ``__dict__``, without going through ``getattr``."""
    try:
        instance_dict = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        return {}
    return instance_dict if isinstance(instance_dict, dict) else {}


def _static_hook_attr(
    obj: object, name: str
) -> tuple[object, Callable[..., object]] | None:
    """Return ``(marker_holder, function)`` for ``name`` on ``obj``, else None.

    Lookup avoids ``getattr()`` so that properties, ``cached_property`` and
    other descriptors are skipped instead of being evaluated -- hooks provided
    through such a descriptor (or only through ``__getattr__``) are not
    supported. Only plain functions, :class:`classmethod`, :class:`staticmethod`
    and already-bound :class:`~types.MethodType` objects are hookable.

    ``marker_holder`` is the object that may carry the hookimpl/hookspec
    options: the ``classmethod``/``staticmethod`` wrapper when the marker was
    applied above it, the underlying function otherwise. ``function`` is bound
    exactly the way ``getattr()`` would have bound it.
    """
    if not (inspect.isclass(obj) or inspect.ismodule(obj)):
        # Values stored on the instance itself -- in ``__dict__`` or in a
        # ``__slots__`` slot -- are handed out by ``getattr()`` as they are,
        # bypassing the descriptor protocol, so they must not be bound here.
        value = _instance_dict(obj).get(name, _ABSENT)
        if value is _ABSENT:
            slot = inspect.getattr_static(obj, name, None)
            if isinstance(slot, types.MemberDescriptorType):
                # Reading a slot runs no user code.
                try:
                    value = slot.__get__(obj, type(obj))
                except AttributeError:
                    value = _ABSENT
        if value is not _ABSENT:
            if isinstance(value, types.MethodType):
                return value.__func__, value
            if inspect.isfunction(value):
                return value, value
            return None

    static: object = inspect.getattr_static(obj, name, None)
    if isinstance(static, staticmethod):
        return static, static.__func__
    if isinstance(static, classmethod):
        owner = obj if inspect.isclass(obj) else type(obj)
        return static, cast(Callable[..., object], static.__get__(owner, owner))
    if isinstance(static, types.MethodType):
        return static.__func__, static
    if inspect.isfunction(static):
        if inspect.isclass(obj) or inspect.ismodule(obj):
            return static, static
        return static, static.__get__(obj, type(obj))
    return None


def _get_marker_opts(holder: object, attrname: str) -> dict[str, Any] | None:
    """Read marker options from ``holder``, falling back to ``__func__``."""
    opts = getattr(holder, attrname, None)
    if opts is not None:
        return opts if isinstance(opts, dict) else None
    func = getattr(holder, "__func__", None)
    if func is not None:
        opts = getattr(func, attrname, None)
        if opts is not None:
            return opts if isinstance(opts, dict) else None
    return None


class PluginValidationError(Exception):
    """Plugin failed validation.

    :param plugin: The plugin which failed validation.
    :param message: Error message.
    """

    def __init__(self, plugin: _Plugin, message: str) -> None:
        super().__init__(message)
        #: The plugin which failed validation.
        self.plugin = plugin


@dataclass(frozen=True)
class HistoricReplay:
    """A historic hook replay which was executed by a batch registration.

    Instances are exposed through :attr:`PluginBatchRegistrationError.executed`
    so callers can tell which side effects happened before a replay failed.
    """

    plugin: _Plugin
    plugin_name: str
    hook_name: str
    kwargs: Mapping[str, object]
    result: object | None = None
    error: BaseException | None = None


class PluginBatchRegistrationError(Exception):
    """A batch was committed, but replaying a historic hook failed.

    Validation errors are raised before anything is committed and use
    :class:`PluginValidationError` instead.  Once the batch is committed all
    plugins are visible together; this error reports the historic callbacks
    which already ran so their side effects can be inspected or compensated.
    """

    def __init__(
        self,
        cause: BaseException,
        *,
        executed: Sequence[HistoricReplay],
        failed: HistoricReplay,
        pending: Sequence[tuple[str, str]],
        registered_names: Sequence[str],
    ) -> None:
        self.error = cause
        self.cause = cause
        self.original_exception = cause
        self.executed = list(executed)
        self.replayed = self.executed
        self.side_effects = self.executed
        self.failed = failed
        self.pending = list(pending)
        self.remaining = self.pending
        self.registered_names = list(registered_names)
        self.registered = self.registered_names
        self.committed = self.registered_names
        self.plugin = failed.plugin
        self.plugin_name = failed.plugin_name
        self.hook_name = failed.hook_name
        super().__init__(
            f"Historic replay failed for plugin {failed.plugin_name!r} "
            f"on hook {failed.hook_name!r}: {cause}. "
            f"The batch was committed as {self.registered_names!r}; "
            f"executed replays: {self._describe(self.executed)}; "
            f"not replayed: {[name for name, _ in self.pending]!r}"
        )

    @staticmethod
    def _describe(replays: Sequence[HistoricReplay]) -> list[tuple[str, str]]:
        return [(replay.plugin_name, replay.hook_name) for replay in replays]


# Aliases kept short for callers which only care that the batch/replay failed.
PluginReplayError = PluginBatchRegistrationError
BatchRegistrationError = PluginBatchRegistrationError


@dataclass
class _StagedPlugin:
    plugin: _Plugin
    name: str
    hookimpls: list[tuple[str, HookImpl, bool]]


@dataclass(frozen=True)
class _ReplayPlan:
    hook: HookCaller
    hookimpl: HookImpl
    verified: bool


_ReplayCall: TypeAlias = tuple[
    HookCaller,
    HookImpl,
    Mapping[str, object],
    Callable[[Any], None] | None,
]


class PluginManager:
    """Core class which manages registration of plugin objects and 1:N hook
    calling.

    You can register new hooks by calling :meth:`add_hookspecs(module_or_class)
    <PluginManager.add_hookspecs>`.

    You can register plugin objects (which contain hook implementations) by
    calling :meth:`register(plugin) <PluginManager.register>`.

    For debugging purposes you can call :meth:`PluginManager.enable_tracing`
    which will subsequently send debug information to the trace helper.

    :param project_name:
        The short project name. Prefer snake case. Make sure it's unique!
    """

    def __init__(self, project_name: str) -> None:
        #: The project name.
        self.project_name: Final = project_name
        self._name2plugin: Final[dict[str, _Plugin]] = {}
        self._name2dist: Final[dict[str, importlib.metadata.Distribution]] = {}
        #: The "hook relay", used to call a hook on all registered plugins.
        #: See :ref:`calling`.
        self.hook: Final = HookRelay()
        #: The tracing entry point. See :ref:`tracing`.
        self.trace: Final[_tracing.TagTracerSub] = _tracing.TagTracer().get(
            "pluginmanage"
        )
        self._inner_hookexec = _multicall

    def _hookexec(
        self,
        hook_name: str,
        methods: Sequence[HookImpl],
        kwargs: Mapping[str, object],
        firstresult: bool,
    ) -> object | list[object]:
        # called from all hookcaller instances.
        # enable_tracing will set its own wrapping function at self._inner_hookexec
        return self._inner_hookexec(hook_name, methods, kwargs, firstresult)

    def register(self, plugin: _Plugin, name: str | None = None) -> str | None:
        """Register a plugin and return its name.

        :param name:
            The name under which to register the plugin. If not specified, a
            name is generated using :func:`get_canonical_name`.

        :returns:
            The plugin name. If the name is blocked from registering, returns
            ``None``.

        If the plugin is already registered, raises a :exc:`ValueError`.
        """
        if plugin is None:
            # Registering a `None` plugin causes problems (#731). However, some
            # users are doing it, so can't error out (#749). Just ignore
            # instead.
            return None

        plugin_name = name or self.get_canonical_name(plugin)

        if plugin_name in self._name2plugin:
            if self._name2plugin.get(plugin_name, -1) is None:
                return None  # blocked plugin, return None to indicate no registration
            raise ValueError(
                "Plugin name already registered: "
                f"{plugin_name}={plugin}\n{self._name2plugin}"
            )

        if plugin in self._name2plugin.values():
            raise ValueError(
                "Plugin already registered under a different name: "
                f"{plugin_name}={plugin}\n{self._name2plugin}"
            )

        # Validate every hookimpl before changing any state, so a plugin that
        # fails validation leaves the manager untouched.
        hookimpls: list[tuple[str, HookImpl, bool]] = []
        for attr_name in dir(plugin):
            hookimpl_opts = self.parse_hookimpl_opts(plugin, attr_name)
            if hookimpl_opts is not None:
                normalize_hookimpl_opts(hookimpl_opts)
                found = _static_hook_attr(plugin, attr_name)
                # Only reachable when a subclass overrode parse_hookimpl_opts
                # to claim an attribute pluggy cannot bind.
                assert found is not None, (
                    f"{plugin!r}.{attr_name} is not a hookable attribute"
                )
                method: _HookImplFunction[object] = found[1]
                hookimpl = HookImpl(
                    plugin,
                    plugin_name,
                    method,
                    hookimpl_opts,
                    is_staticmethod=isinstance(found[0], staticmethod),
                )
                hook_name = hookimpl_opts.get("specname") or attr_name
                hook: HookCaller | None = getattr(self.hook, hook_name, None)
                verified = False
                if hook is not None and hook.has_spec():
                    self._verify_hook(hook, hookimpl)
                    verified = True
                hookimpls.append((hook_name, hookimpl, verified))

        self._name2plugin[plugin_name] = plugin
        for hook_name, hookimpl, verified in hookimpls:
            hook = getattr(self.hook, hook_name, None)
            if hook is None:
                hook = HookCaller(hook_name, self._hookexec)
                setattr(self.hook, hook_name, hook)
            elif not verified and hook.has_spec():
                # An earlier impl's historic replay added this spec after the
                # first pass. Failing here leaves the plugin partially
                # registered, but only user code during replay can get here.
                self._verify_hook(hook, hookimpl)
            hook._maybe_apply_history(hookimpl)
            hook._add_hookimpl(hookimpl)
        return plugin_name

    def register_many(
        self,
        plugins: Iterable[_Plugin | tuple[_Plugin, str | None] | tuple[str, _Plugin]]
        | Mapping[str, _Plugin],
        names: Iterable[str | None] | None = None,
    ) -> list[str | None]:
        """Register several plugins as one validated batch.

        ``plugins`` may be an iterable of plugin objects, an iterable of
        ``(plugin, name)`` pairs, or a mapping of names to plugins.  ``names``
        can be supplied separately when plain plugin objects are used.

        The returned list has one entry per input plugin: the registered name,
        or ``None`` for an ignored ``None`` plugin or a blocked name.

        All names are reserved, and every hook implementation is checked
        against its hook specification (including wrapper and historic
        compatibility), before the registry or any hook implementation is
        changed.  A validation error therefore leaves the manager untouched
        and performs no historic replay.

        After validation, every plugin name and hook implementation is
        installed first.  Historic calls are replayed only after that commit
        boundary, so code invoked during replay sees the complete batch rather
        than a partially populated registry.  If replay fails, the batch stays
        committed; :class:`PluginBatchRegistrationError` reports which replays
        already ran.
        """
        normalized = self._normalize_batch(plugins, names)
        staged: list[_StagedPlugin] = []
        result: list[str | None] = []
        reserved_names: dict[str, _Plugin] = {}
        reserved_plugins: list[_Plugin] = []

        existing_plugins = [
            plugin for plugin in self._name2plugin.values() if plugin is not None
        ]

        # Reserve all names before constructing HookImpl objects.  No manager
        # state is changed here, so a later validation error is a no-op.
        for plugin, requested_name in normalized:
            if plugin is None:
                result.append(None)
                continue

            plugin_name = requested_name or self.get_canonical_name(plugin)
            if plugin_name in self._name2plugin:
                if self._name2plugin.get(plugin_name, -1) is None:
                    result.append(None)
                    continue
                raise ValueError(
                    "Plugin name already registered: "
                    f"{plugin_name}={plugin}\n{self._name2plugin}"
                )
            if plugin_name in reserved_names:
                raise ValueError(
                    "Plugin name already registered in this batch: "
                    f"{plugin_name}={plugin}"
                )
            if any(plugin == other for other in existing_plugins) or any(
                plugin == other for other in reserved_plugins
            ):
                raise ValueError(
                    "Plugin already registered under a different name: "
                    f"{plugin_name}={plugin}\n{self._name2plugin}"
                )

            reserved_names[plugin_name] = plugin
            reserved_plugins.append(plugin)
            result.append(plugin_name)

        # Validate every hook implementation against the existing hookspecs
        # without touching hook callers or replaying any call history.
        for plugin_name, plugin in reserved_names.items():
            staged.append(
                _StagedPlugin(
                    plugin,
                    plugin_name,
                    self._stage_hookimpls(plugin, plugin_name),
                )
            )

        replay_plan = self._commit_batch(staged)
        self._replay_batch(replay_plan, [plugin.name for plugin in staged])
        return result

    #: Alias for :meth:`register_many`.
    register_batch = register_many

    def _normalize_batch(
        self,
        plugins: Iterable[_Plugin | tuple[_Plugin, str | None] | tuple[str, _Plugin]]
        | Mapping[str, _Plugin],
        names: Iterable[str | None] | None,
    ) -> list[tuple[_Plugin, str | None]]:
        if isinstance(plugins, Mapping):
            if names is not None:
                raise TypeError(
                    "names cannot be combined with a name-to-plugin mapping"
                )
            return [(plugin, name) for name, plugin in plugins.items()]

        items = list(plugins)
        if names is None:
            normalized: list[tuple[_Plugin, str | None]] = []
            for item in items:
                if isinstance(item, tuple) and len(item) == 2:
                    first, second = item
                    if second is None or isinstance(second, str):
                        normalized.append((first, second))
                        continue
                    if isinstance(first, str):
                        normalized.append((second, first))
                        continue
                normalized.append((item, None))
            return normalized

        names_list = list(names)
        if len(names_list) != len(items):
            raise ValueError("plugins and names must have the same length")
        return list(zip(items, names_list))

    def _stage_hookimpls(
        self, plugin: _Plugin, plugin_name: str
    ) -> list[tuple[str, HookImpl, bool]]:
        hookimpls: list[tuple[str, HookImpl, bool]] = []
        for attr_name in dir(plugin):
            hookimpl_opts = self.parse_hookimpl_opts(plugin, attr_name)
            if hookimpl_opts is None:
                continue
            normalize_hookimpl_opts(hookimpl_opts)
            found = _static_hook_attr(plugin, attr_name)
            assert found is not None, (
                f"{plugin!r}.{attr_name} is not a hookable attribute"
            )
            method: _HookImplFunction[object] = found[1]
            hookimpl = HookImpl(
                plugin,
                plugin_name,
                method,
                hookimpl_opts,
                is_staticmethod=isinstance(found[0], staticmethod),
            )
            hook_name = hookimpl_opts.get("specname") or attr_name
            hook: HookCaller | None = getattr(self.hook, hook_name, None)
            verified = False
            if hook is not None and hook.has_spec():
                self._verify_hook(hook, hookimpl)
                verified = True
            hookimpls.append((hook_name, hookimpl, verified))
        return hookimpls

    def _commit_batch(self, staged: Sequence[_StagedPlugin]) -> list[_ReplayPlan]:
        name2plugin_before = dict(self._name2plugin)
        hookimpls_before: dict[HookCaller, list[HookImpl]] = {}
        new_hook_names: list[str] = []
        replay_plan: list[_ReplayPlan] = []

        try:
            for plugin in staged:
                for hook_name, hookimpl, verified in plugin.hookimpls:
                    hook: HookCaller | None = getattr(self.hook, hook_name, None)
                    if hook is None:
                        hook = HookCaller(hook_name, self._hookexec)
                        setattr(self.hook, hook_name, hook)
                        new_hook_names.append(hook_name)
                    elif hook not in hookimpls_before:
                        hookimpls_before[hook] = list(hook._hookimpls)
                    replay_plan.append(_ReplayPlan(hook, hookimpl, verified))

            # Publish all names in one step, then install all implementations.
            # No plugin code runs between these operations, so a hook call can
            # only observe the registry before or after the complete batch.
            self._name2plugin.update({plugin.name: plugin.plugin for plugin in staged})
            for plan in replay_plan:
                plan.hook._add_hookimpl(plan.hookimpl)
        except BaseException:
            self._name2plugin.clear()
            self._name2plugin.update(name2plugin_before)
            for hook, hookimpls in hookimpls_before.items():
                hook._hookimpls[:] = hookimpls
            for hook_name in new_hook_names:
                self.hook.__dict__.pop(hook_name, None)
            raise

        return replay_plan

    def _replay_batch(
        self, replay_plan: Sequence[_ReplayPlan], registered_names: Sequence[str]
    ) -> None:
        # Fix the replay work at the commit boundary.  Calls made while a
        # replay is running apply to future registrations, not to this batch.
        replay_calls: list[_ReplayCall] = []
        for plan in replay_plan:
            hook = plan.hook
            if not hook.is_historic():
                continue
            assert hook._call_history is not None
            for kwargs, result_callback in hook._call_history:
                replay_calls.append((hook, plan.hookimpl, kwargs, result_callback))

        executed: list[HistoricReplay] = []
        for index, (hook, hookimpl, kwargs, result_callback) in enumerate(replay_calls):
            replay = HistoricReplay(
                hookimpl.plugin,
                hookimpl.plugin_name,
                hook.name,
                dict(kwargs),
            )
            try:
                res = hook._hookexec(hook.name, [hookimpl], kwargs, False)
            except BaseException as error:
                raise PluginBatchRegistrationError(
                    error,
                    executed=executed,
                    failed=HistoricReplay(
                        replay.plugin,
                        replay.plugin_name,
                        replay.hook_name,
                        replay.kwargs,
                        error=error,
                    ),
                    pending=self._pending_replays(replay_calls[index + 1 :]),
                    registered_names=registered_names,
                ) from error

            executed_replay = HistoricReplay(
                replay.plugin,
                replay.plugin_name,
                replay.hook_name,
                replay.kwargs,
                result=res,
            )
            executed.append(executed_replay)
            if res and result_callback is not None:
                assert isinstance(res, list)
                try:
                    result_callback(res[0])
                except BaseException as error:
                    raise PluginBatchRegistrationError(
                        error,
                        executed=executed,
                        failed=HistoricReplay(
                            replay.plugin,
                            replay.plugin_name,
                            replay.hook_name,
                            replay.kwargs,
                            result=res,
                            error=error,
                        ),
                        pending=self._pending_replays(replay_calls[index + 1 :]),
                        registered_names=registered_names,
                    ) from error

        # A replay may have added hook specs for implementations which were
        # unknown during the validation phase.  Verify those now, still inside
        # the same boundary and with the full batch already visible.
        for plan in replay_plan:
            hook = plan.hook
            hookimpl = plan.hookimpl
            if not plan.verified and hook.has_spec():
                self._verify_hook(hook, hookimpl)

        return

    @staticmethod
    def _pending_replays(
        replay_calls: Sequence[_ReplayCall],
    ) -> list[tuple[str, str]]:
        return [
            (hookimpl.plugin_name, hook.name)
            for hook, hookimpl, _kwargs, _callback in replay_calls
        ]

    def parse_hookimpl_opts(self, plugin: _Plugin, name: str) -> HookimplOpts | None:
        """Try to obtain a hook implementation from an item with the given name
        in the given plugin which is being searched for hook impls.

        :returns:
            The parsed hookimpl options, or None to skip the given item.

        This method can be overridden by ``PluginManager`` subclasses to
        customize how hook implementation are picked up. By default, returns the
        options for items decorated with :class:`HookimplMarker`.

        Discovery uses :func:`inspect.getattr_static` so properties and other
        descriptors are not executed. Only functions, classmethods,
        staticmethods, and bound methods are considered.
        """
        found = _static_hook_attr(plugin, name)
        if found is None:
            return None
        return cast(
            HookimplOpts | None,
            _get_marker_opts(found[0], self.project_name + "_impl"),
        )

    def unregister(
        self, plugin: _Plugin | None = None, name: str | None = None
    ) -> Any | None:
        """Unregister a plugin and all of its hook implementations.

        The plugin can be specified either by the plugin object or the plugin
        name. If both are specified, they must agree.

        Returns the unregistered plugin, or ``None`` if not found.

        :raises TypeError:
            If neither ``plugin`` nor ``name`` is given.
        :raises ValueError:
            If ``plugin`` is given but is not registered.
        """
        if name is None:
            if plugin is None:
                raise TypeError("one of name or plugin needs to be specified")
            name = self.get_name(plugin)
            if name is None:
                raise ValueError("plugin is not registered")

        if plugin is None:
            plugin = self.get_plugin(name)
            if plugin is None:
                return None
        else:
            # Both given: hook callers are looked up by plugin but the registry
            # entry is removed by name, so they must refer to the same plugin.
            registered_plugin = self._name2plugin.get(name)
            registered_name = self.get_name(plugin)
            if (registered_plugin is not None and registered_plugin is not plugin) or (
                registered_name is not None and registered_name != name
            ):
                raise ValueError(
                    f"Plugin name {name!r} and plugin {plugin!r} do not agree"
                    f" (name is registered to {registered_plugin!r},"
                    f" plugin is registered as {registered_name!r})"
                )

        hookcallers = self.get_hookcallers(plugin)
        if hookcallers:
            for hookcaller in hookcallers:
                hookcaller._remove_plugin(plugin)

        if not self.is_blocked(name):
            self._name2plugin.pop(name, None)
        self._name2dist.pop(name, None)

        return plugin

    def set_blocked(self, name: str) -> None:
        """Block registrations of the given name, unregister if already registered."""
        self.unregister(name=name)
        self._name2plugin[name] = None

    def is_blocked(self, name: str) -> bool:
        """Return whether the given plugin name is blocked."""
        return name in self._name2plugin and self._name2plugin[name] is None

    def unblock(self, name: str) -> bool:
        """Unblocks a name.

        Returns whether the name was actually blocked.
        """
        if self._name2plugin.get(name, -1) is None:
            del self._name2plugin[name]
            return True
        return False

    def add_hookspecs(self, module_or_class: _Namespace) -> None:
        """Add new hook specifications defined in the given ``module_or_class``.

        Functions are recognized as hook specifications if they have been
        decorated with a matching :class:`HookspecMarker`.
        """
        names = []
        for name in dir(module_or_class):
            spec_opts = self.parse_hookspec_opts(module_or_class, name)
            if spec_opts is not None:
                hc: HookCaller | None = getattr(self.hook, name, None)
                if hc is None:
                    hc = HookCaller(name, self._hookexec, module_or_class, spec_opts)
                    setattr(self.hook, name, hc)
                else:
                    # Plugins registered this hook without knowing the spec.
                    hc.set_specification(module_or_class, spec_opts)
                    for hookfunction in hc.get_hookimpls():
                        self._verify_hook(hc, hookfunction)
                names.append(name)

        if not names:
            raise ValueError(
                f"did not find any {self.project_name!r} hooks in {module_or_class!r}"
            )

    def parse_hookspec_opts(
        self, module_or_class: _Namespace, name: str
    ) -> HookspecOpts | None:
        """Try to obtain a hook specification from an item with the given name
        in the given module or class which is being searched for hook specs.

        :returns:
            The parsed hookspec options for defining a hook, or None to skip the
            given item.

        This method can be overridden by ``PluginManager`` subclasses to
        customize how hook specifications are picked up. By default, returns the
        options for items decorated with :class:`HookspecMarker`.

        Discovery uses :func:`inspect.getattr_static` so properties and other
        descriptors are not executed. Only functions, classmethods,
        staticmethods, and bound methods are considered.
        """
        found = _static_hook_attr(module_or_class, name)
        if found is None:
            return None
        return cast(
            HookspecOpts | None,
            _get_marker_opts(found[0], self.project_name + "_spec"),
        )

    def get_plugins(self) -> set[Any]:
        """Return a set of all registered plugin objects."""
        return {x for x in self._name2plugin.values() if x is not None}

    def is_registered(self, plugin: _Plugin) -> bool:
        """Return whether the plugin is already registered."""
        return any(plugin == val for val in self._name2plugin.values())

    def get_canonical_name(self, plugin: _Plugin) -> str:
        """Return a canonical name for a plugin object.

        Note that a plugin may be registered under a different name
        specified by the caller of :meth:`register(plugin, name) <register>`.
        To obtain the name of a registered plugin use :meth:`get_name(plugin)
        <get_name>` instead.
        """
        name: str | None = getattr(plugin, "__name__", None)
        return name or str(id(plugin))

    def get_plugin(self, name: str) -> Any | None:
        """Return the plugin registered under the given name, if any."""
        return self._name2plugin.get(name)

    def has_plugin(self, name: str) -> bool:
        """Return whether a plugin with the given name is registered."""
        return self.get_plugin(name) is not None

    def get_name(self, plugin: _Plugin) -> str | None:
        """Return the name the plugin is registered under, or ``None`` if
        is isn't."""
        for name, val in self._name2plugin.items():
            if plugin == val:
                return name
        return None

    def _verify_hook(self, hook: HookCaller, hookimpl: HookImpl) -> None:
        if hook.is_historic() and (hookimpl.hookwrapper or hookimpl.wrapper):
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r}\nhook {hook.name!r}\n"
                "historic incompatible with yield/wrapper/hookwrapper",
            )

        assert hook.spec is not None
        if hook.spec.warn_on_impl:
            _warn_for_function(hook.spec.warn_on_impl, hookimpl.function)

        # positional arg checking
        notinspec = set(hookimpl.argnames) - (
            set(hook.spec.argnames) | set(hook.spec.kwargnames)
        )
        if notinspec:
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r} for hook {hook.name!r}\n"
                f"hookimpl definition: {_formatdef(hookimpl.function)}\n"
                f"Argument(s) {notinspec} are declared in the hookimpl but "
                "can not be found in the hookspec",
            )

        if hook.spec.warn_on_impl_args:
            for hookimpl_argname in hookimpl.argnames + hookimpl.kwargnames:
                argname_warning = hook.spec.warn_on_impl_args.get(hookimpl_argname)
                if argname_warning is not None:
                    _warn_for_function(argname_warning, hookimpl.function)

        if (
            hookimpl.wrapper or hookimpl.hookwrapper
        ) and not inspect.isgeneratorfunction(hookimpl.function):
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r} for hook {hook.name!r}\n"
                f"hookimpl definition: {_formatdef(hookimpl.function)}\n"
                "Declared as wrapper=True or hookwrapper=True "
                "but function is not a generator function",
            )

        if hookimpl.wrapper and hookimpl.hookwrapper:
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r} for hook {hook.name!r}\n"
                f"hookimpl definition: {_formatdef(hookimpl.function)}\n"
                "The wrapper=True and hookwrapper=True options are mutually exclusive",
            )

    def check_pending(self) -> None:
        """Verify that all hooks which have not been verified against a
        hook specification are optional, otherwise raise
        :exc:`PluginValidationError`."""
        for name in self.hook.__dict__:
            if name[0] == "_":
                continue
            hook: HookCaller = getattr(self.hook, name)
            if not hook.has_spec():
                for hookimpl in hook.get_hookimpls():
                    if not hookimpl.optionalhook:
                        raise PluginValidationError(
                            hookimpl.plugin,
                            f"unknown hook {name!r} in plugin {hookimpl.plugin!r}",
                        )

    def load_setuptools_entrypoints(self, group: str, name: str | None = None) -> int:
        """Load modules from querying the specified setuptools ``group``.

        :param group:
            Entry point group to load plugins.
        :param name:
            If given, loads only plugins with the given ``name``.

        :return:
            The number of plugins loaded by this call.
        """
        import importlib.metadata

        count = 0
        for dist in list(importlib.metadata.distributions()):
            for ep in dist.entry_points:
                if (
                    ep.group != group
                    or (name is not None and ep.name != name)
                    # already registered
                    or self.has_plugin(ep.name)
                    or self.is_blocked(ep.name)
                ):
                    continue
                plugin = ep.load()
                plugin_name = self.register(plugin, name=ep.name)
                if plugin_name is None:
                    continue
                self._name2dist[plugin_name] = dist
                count += 1
        return count

    def list_plugin_distinfo(self) -> list[tuple[_Plugin, DistFacade]]:
        """Return a list of (plugin, distinfo) pairs for all
        setuptools-registered plugins.

        .. note::
            The distinfo objects are wrapped with :class:`~pluggy._compat.DistFacade`
            for backward compatibility with the legacy pkg_resources API.
            Prefer :meth:`list_plugin_distributions` for raw
            :class:`importlib.metadata.Distribution` objects.
        """
        from ._compat import DistFacade

        return [
            (plugin, DistFacade(dist))
            for plugin, dist in self.list_plugin_distributions()
        ]

    def list_plugin_distributions(
        self,
    ) -> list[tuple[_Plugin, importlib.metadata.Distribution]]:
        """Return a list of (plugin, distribution) pairs for all plugins
        loaded via entry points.

        .. versionadded:: 1.7
        """
        return [
            (self._name2plugin[name], dist) for name, dist in self._name2dist.items()
        ]

    def list_name_plugin(self) -> list[tuple[str, _Plugin]]:
        """Return a list of (name, plugin) pairs for all registered plugins."""
        return list(self._name2plugin.items())

    def get_hookcallers(self, plugin: _Plugin) -> list[HookCaller] | None:
        """Get all hook callers for the specified plugin.

        :returns:
            The hook callers, or ``None`` if ``plugin`` is not registered in
            this plugin manager.
        """
        if self.get_name(plugin) is None:
            return None
        hookcallers = []
        for hookcaller in self.hook.__dict__.values():
            if any(impl.plugin is plugin for impl in hookcaller.get_hookimpls()):
                hookcallers.append(hookcaller)
        return hookcallers

    def add_hookcall_monitoring(
        self, before: _BeforeTrace, after: _AfterTrace
    ) -> Callable[[], None]:
        """Add before/after tracing functions for all hooks.

        Returns an undo function which, when called, removes the added tracers.

        ``before(hook_name, hook_impls, kwargs)`` will be called ahead
        of all hook calls and receive a hookcaller instance, a list
        of HookImpl instances and the keyword arguments for the hook call.

        ``after(outcome, hook_name, hook_impls, kwargs)`` receives the
        same arguments as ``before`` but also a :class:`~pluggy.Result` object
        which represents the result of the overall hook call.
        """
        oldcall = self._inner_hookexec

        def traced_hookexec(
            hook_name: str,
            hook_impls: Sequence[HookImpl],
            caller_kwargs: Mapping[str, object],
            firstresult: bool,
        ) -> object | list[object]:
            before(hook_name, hook_impls, caller_kwargs)
            outcome = Result.from_call(
                lambda: oldcall(hook_name, hook_impls, caller_kwargs, firstresult)
            )
            after(outcome, hook_name, hook_impls, caller_kwargs)
            return outcome.get_result()

        self._inner_hookexec = traced_hookexec

        def undo() -> None:
            self._inner_hookexec = oldcall

        return undo

    def enable_tracing(self) -> Callable[[], None]:
        """Enable tracing of hook calls.

        Returns an undo function which, when called, removes the added tracing.
        """
        hooktrace = self.trace.root.get("hook")

        def before(
            hook_name: str, methods: Sequence[HookImpl], kwargs: Mapping[str, object]
        ) -> None:
            hooktrace.root.indent += 1
            hooktrace(hook_name, kwargs)

        def after(
            outcome: Result[object],
            hook_name: str,
            methods: Sequence[HookImpl],
            kwargs: Mapping[str, object],
        ) -> None:
            if outcome.exception is None:
                # The trailing {} ends the message: without it a dict result
                # would be listed as if it were the call's arguments.
                hooktrace("finish", hook_name, "-->", outcome.get_result(), {})
            hooktrace.root.indent -= 1

        return self.add_hookcall_monitoring(before, after)

    def subset_hook_caller(
        self, name: str, remove_plugins: Iterable[_Plugin]
    ) -> HookCaller:
        """Return a proxy :class:`~pluggy.HookCaller` for the named hook which
        calls all registered plugins except the ones from remove_plugins."""
        orig: HookCaller = getattr(self.hook, name)
        plugins_to_remove = set(remove_plugins)
        # Optimization: discard plugins to remove which don't actually implement
        # the hook, to make checks faster.
        plugins_to_remove.intersection_update(
            hookimpl.plugin for hookimpl in orig._hookimpls
        )
        # Optimization: if none of the plugins to remove actually implement the
        # hook, avoid the subset hook caller overhead.
        if not plugins_to_remove:
            return orig
        return _SubsetHookCaller(orig, plugins_to_remove)


def _formatdef(func: Callable[..., object]) -> str:
    return f"{func.__name__}{inspect.signature(func)}"
