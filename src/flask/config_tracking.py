from __future__ import annotations

import contextvars
import dataclasses
import itertools
import sys
import time
import typing as t
import weakref
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import field
from typing import Any
from typing import TypeVar

from .globals import _cv_app

if t.TYPE_CHECKING:
    from .app import Flask
    from .config import Config

STAGE_INIT = "init"
STAGE_REQUEST = "request"
STAGE_TEMPLATE = "template"
STAGE_APP_CONTEXT = "app_context"
STAGE_MANUAL = "manual"

_UNSET = object()
_T = TypeVar("_T")

_cv_reader: contextvars.ContextVar[_ReaderScope | None] = contextvars.ContextVar(
    "flask.config_reader", default=None
)
_cv_stage: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "flask.config_stage", default=None
)
_cv_template_name: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "flask.config_template_name", default=None
)
_cv_trial_stack: contextvars.ContextVar[tuple[ConfigTrial, ...]] = (
    contextvars.ContextVar("flask.config_trial_stack", default=())
)


def _safe_repr(value: Any) -> str:
    try:
        return repr(value)
    except Exception:
        return f"<{type(value).__name__!s} representation failed>"


def _json_safe(value: Any) -> Any:
    try:
        import json

        json.dumps(value)
    except (TypeError, ValueError):
        return _safe_repr(value)
    return value


@dataclasses.dataclass(frozen=True, slots=True)
class ConfigDependency:
    """An explicit configuration key required or observed by an extension.

    The owner is normally supplied by
    :meth:`ConfigUsageTracker.register_extension` or the extension scope.
    """

    key: str
    owner: str | None = None
    stage: str | None = None
    required: bool = False
    description: str = ""

    @classmethod
    def coerce(
        cls, value: str | ConfigDependency | Mapping[str, Any]
    ) -> ConfigDependency:
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            return cls(key=value)
        if isinstance(value, Mapping):
            key = value.get("key")
            if not isinstance(key, str):
                raise TypeError(
                    "A config dependency mapping must contain a string 'key'."
                )
            return cls(
                key=key,
                owner=value.get("owner")
                if isinstance(value.get("owner"), str)
                else None,
                stage=value.get("stage")
                if isinstance(value.get("stage"), str)
                else None,
                required=bool(value.get("required", False)),
                description=str(value.get("description", "")),
            )
        raise TypeError(
            "Config dependencies must be strings, ConfigDependency, or mappings."
        )


@dataclasses.dataclass(frozen=True, slots=True)
class ConfigReadSource:
    """The first application frame responsible for a configuration read."""

    file: str
    line: int
    function: str

    def to_dict(self) -> dict[str, Any]:
        return {"file": self.file, "line": self.line, "function": self.function}


@dataclasses.dataclass(frozen=True, slots=True)
class ConfigRead:
    """One observed ``app.config[key]`` or ``app.config.get(key)`` read."""

    sequence: int
    app_name: str
    app_id: int
    key: str
    value: Any
    value_repr: str
    owner: str | None
    owner_id: int | None
    stage: str
    template: str | None
    request_id: str | None
    trial_id: str | None
    declared: bool
    source: ConfigReadSource | None
    monotonic_ns: int

    def to_dict(self, *, json_safe: bool = False) -> dict[str, Any]:
        value = _json_safe(self.value) if json_safe else self.value
        return {
            "sequence": self.sequence,
            "app_name": self.app_name,
            "app_id": self.app_id,
            "key": self.key,
            "value": value,
            "value_repr": self.value_repr,
            "owner": self.owner,
            "owner_id": self.owner_id,
            "stage": self.stage,
            "template": self.template,
            "request_id": self.request_id,
            "trial_id": self.trial_id,
            "declared": self.declared,
            "source": self.source.to_dict() if self.source is not None else None,
            "monotonic_ns": self.monotonic_ns,
        }


@dataclasses.dataclass
class ConfigView:
    """The configuration subset and observed values used by one extension."""

    app_name: str
    owner: str
    owner_id: int | None
    dependencies: tuple[str, ...]
    reads: tuple[ConfigRead, ...]
    values: dict[str, Any] = field(default_factory=dict)
    stage_values: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def keys(self) -> tuple[str, ...]:
        return tuple(self.values)

    def to_dict(self, *, json_safe: bool = False) -> dict[str, Any]:
        def value_map(values: Mapping[str, Any]) -> dict[str, Any]:
            return {
                key: (_json_safe(value) if json_safe else value)
                for key, value in values.items()
            }

        return {
            "app_name": self.app_name,
            "owner": self.owner,
            "owner_id": self.owner_id,
            "dependencies": list(self.dependencies),
            "values": value_map(self.values),
            "stage_values": {
                stage: value_map(values) for stage, values in self.stage_values.items()
            },
            "reads": [read.to_dict(json_safe=json_safe) for read in self.reads],
        }


@dataclasses.dataclass(frozen=True, slots=True)
class _ReaderScope:
    name: str | None = None
    owner: Any = None
    stage: str | None = None


@dataclasses.dataclass
class _OwnerRecord:
    name: str
    object_ref: weakref.ref[Any] | None
    owner_id: int | None
    dependencies: dict[str, ConfigDependency]


class ConfigTrial:
    """A scoped, reversible replacement for one or more configuration values.

    The underlying :class:`~flask.Config` mapping is not mutated. The active
    overlay is visible to indexed reads and mapping views while the context is
    open. Reads made in the block are attached to this trial and are kept out
    of the canonical baseline read log.
    """

    def __init__(
        self,
        tracker: ConfigUsageTracker,
        config: Config,
        changes: Mapping[str, Any],
        *,
        name: str | None = None,
        trial_id: str | None = None,
    ) -> None:
        self._tracker = tracker
        self._config_ref = weakref.ref(config)
        self.changes = dict(changes)
        self.name = name
        self.trial_id = trial_id or f"config-trial-{next(tracker._trial_counter):04d}"
        self.active = False
        self.records: list[ConfigRead] = []
        self._token: contextvars.Token[tuple[ConfigTrial, ...]] | None = None

    @property
    def config(self) -> Config:
        config = self._config_ref()
        if config is None:
            raise RuntimeError("Config trial's Config has been garbage collected.")
        return config

    def __enter__(self) -> ConfigTrial:
        stack = _cv_trial_stack.get()
        self._token = _cv_trial_stack.set((*stack, self))
        self.active = True
        self._tracker._register_trial(self)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: Any,
    ) -> bool:
        if self._token is not None:
            _cv_trial_stack.reset(self._token)
            self._token = None
        self.active = False
        self._tracker._finish_trial(self)
        return False

    def to_dict(self, *, json_safe: bool = False) -> dict[str, Any]:
        return {
            "trial_id": self.trial_id,
            "name": self.name,
            "active": self.active,
            "changes": {
                key: (_json_safe(value) if json_safe else value)
                for key, value in self.changes.items()
            },
            "reads": [read.to_dict(json_safe=json_safe) for read in self.records],
        }

    def __repr__(self) -> str:
        return f"<ConfigTrial {self.trial_id} changes={sorted(self.changes)!r}>"


class ConfigUsageTracker:
    """Tracks configuration dependencies, actual reads, and trial scopes.

    A tracker is owned by every :class:`~flask.Config` instance as
    ``config.usage``. Ordinary ``app.config[key]`` and ``app.config.get(key)``
    calls are tracked without changing how old extensions use configuration.
    """

    def __init__(self, config: Config) -> None:
        self._config_ref = weakref.ref(config)
        self._app_ref: weakref.ref[Flask] | None = None
        self._sequence = itertools.count(1)
        self._trial_counter = itertools.count(1)
        self._reads: list[ConfigRead] = []
        self._all_reads: list[ConfigRead] = []
        self._owners_by_id: dict[int, _OwnerRecord] = {}
        self._owners_by_name: dict[str, _OwnerRecord] = {}
        self._key_owners: dict[str, list[_OwnerRecord]] = {}
        self._key_dependencies: dict[str, list[ConfigDependency]] = {}
        self._trials: dict[str, ConfigTrial] = {}

    def bind_app(self, app: Flask) -> None:
        """Associate the tracker with the application that owns the config."""

        self._app_ref = weakref.ref(app)

    @property
    def app(self) -> Flask | None:
        return self._app_ref() if self._app_ref is not None else None

    @property
    def reads(self) -> tuple[ConfigRead, ...]:
        """Canonical reads outside explicit trial scopes."""

        return tuple(self._reads)

    @property
    def all_reads(self) -> tuple[ConfigRead, ...]:
        """All reads, including reads performed inside trial scopes."""

        return tuple(self._all_reads)

    @property
    def trials(self) -> tuple[ConfigTrial, ...]:
        return tuple(self._trials.values())

    def _config(self) -> Config:
        config = self._config_ref()
        if config is None:
            raise RuntimeError(
                "Config usage tracker's Config has been garbage collected."
            )
        return config

    def _app_name(self) -> str:
        app = self.app
        if app is not None:
            return str(app.name)
        return f"<{type(self._config()).__name__}>"

    def register_extension(
        self,
        extension: Any,
        *,
        name: str | None = None,
        dependencies: Iterable[str | ConfigDependency | Mapping[str, Any]] = (),
    ) -> _OwnerRecord:
        """Register an extension instance and its explicit config dependencies."""

        if extension is None:
            raise TypeError("extension is required")

        owner_name = name or self._extension_name(extension)
        owner_id = id(extension)
        record = self._owners_by_id.get(owner_id)
        if record is None:
            object_ref: weakref.ref[Any] | None
            try:
                object_ref = weakref.ref(extension)
            except TypeError:
                object_ref = None
            record = _OwnerRecord(owner_name, object_ref, owner_id, {})
            self._owners_by_id[owner_id] = record
        else:
            record.name = owner_name

        declared: list[ConfigDependency] = [
            ConfigDependency.coerce(dependency) for dependency in dependencies
        ]
        class_dependencies = getattr(type(extension), "config_dependencies", ())
        declared.extend(ConfigDependency.coerce(item) for item in class_dependencies)
        instance_dependencies = getattr(extension, "config_dependencies", ())
        if instance_dependencies is not class_dependencies:
            declared.extend(
                ConfigDependency.coerce(item) for item in instance_dependencies
            )

        for dependency in declared:
            dependency = dataclasses.replace(
                dependency, owner=dependency.owner or owner_name
            )
            record.dependencies[dependency.key] = dependency
            self._key_dependencies.setdefault(dependency.key, [])
            if dependency not in self._key_dependencies[dependency.key]:
                self._key_dependencies[dependency.key].append(dependency)
            owners = self._key_owners.setdefault(dependency.key, [])
            if record not in owners:
                owners.append(record)

        self._owners_by_name[owner_name] = record
        return record

    def declare_dependency(
        self,
        dependency: str | ConfigDependency | Mapping[str, Any],
        *,
        owner: Any = None,
        name: str | None = None,
    ) -> ConfigDependency:
        """Declare a key dependency for an extension or a named configuration owner."""

        parsed = ConfigDependency.coerce(dependency)
        if owner is not None:
            if isinstance(owner, str):
                owner_name = owner if name is None else name
                record = self._register_named_owner(owner_name, [parsed])
            else:
                record = self.register_extension(
                    owner, name=name, dependencies=[parsed]
                )
            return record.dependencies[parsed.key]

        if name is not None:
            record = self._register_named_owner(name, [parsed])
            return record.dependencies[parsed.key]

        reader = _cv_reader.get(None)
        if reader is not None and reader.owner is not None:
            return self.declare_dependency(parsed, owner=reader.owner, name=reader.name)
        if reader is not None and reader.name is not None:
            return self.declare_dependency(parsed, name=reader.name)

        self._key_dependencies.setdefault(parsed.key, [])
        if parsed not in self._key_dependencies[parsed.key]:
            self._key_dependencies[parsed.key].append(parsed)
        return parsed

    def _register_named_owner(
        self, name: str, dependencies: list[ConfigDependency]
    ) -> _OwnerRecord:
        record = self._owners_by_name.get(name)
        if record is None:
            record = _OwnerRecord(name, None, None, {})
            self._owners_by_name[name] = record
        for dependency in dependencies:
            dependency = dataclasses.replace(dependency, owner=dependency.owner or name)
            record.dependencies[dependency.key] = dependency
            self._key_dependencies.setdefault(dependency.key, [])
            if dependency not in self._key_dependencies[dependency.key]:
                self._key_dependencies[dependency.key].append(dependency)
            owners = self._key_owners.setdefault(dependency.key, [])
            if record not in owners:
                owners.append(record)
        return record

    @staticmethod
    def _extension_name(extension: Any) -> str:
        for attribute in ("extension_name", "config_owner_name", "name"):
            value = getattr(extension, attribute, None)
            if isinstance(value, str) and value:
                return value
        return type(extension).__name__

    @contextmanager
    def extension_scope(
        self,
        extension: Any = None,
        *,
        name: str | None = None,
        stage: str = STAGE_INIT,
        dependencies: Iterable[str | ConfigDependency | Mapping[str, Any]] = (),
    ) -> t.Iterator[_ReaderScope]:
        """Attribute reads in the block to an extension and an access stage."""

        scope_name = name
        scope_owner: Any = extension
        if extension is not None:
            record = self.register_extension(
                extension, name=name, dependencies=dependencies
            )
            scope_name = record.name
        scope = _ReaderScope(name=scope_name, owner=scope_owner, stage=stage)
        token = _cv_reader.set(scope)
        try:
            yield scope
        finally:
            _cv_reader.reset(token)

    @contextmanager
    def stage_scope(self, stage: str) -> t.Iterator[None]:
        token = _cv_stage.set(stage)
        try:
            yield
        finally:
            _cv_stage.reset(token)

    @contextmanager
    def template_scope(self, template_name: str | None) -> t.Iterator[None]:
        token = _cv_template_name.set(template_name)
        try:
            yield
        finally:
            _cv_template_name.reset(token)

    def trial(
        self,
        changes: Mapping[str, Any] | None = None,
        /,
        *,
        name: str | None = None,
        trial_id: str | None = None,
        **keyword_changes: Any,
    ) -> ConfigTrial:
        """Create a temporary one-value (or multi-value) replacement scope."""

        merged: dict[str, Any] = {}
        if changes is not None:
            merged.update(changes)
        merged.update(keyword_changes)
        return ConfigTrial(
            self,
            self._config(),
            merged,
            name=name,
            trial_id=trial_id,
        )

    def temporary_override(
        self,
        changes: Mapping[str, Any] | None = None,
        /,
        *,
        name: str | None = None,
        trial_id: str | None = None,
        **keyword_changes: Any,
    ) -> ConfigTrial:
        return self.trial(
            changes,
            name=name,
            trial_id=trial_id,
            **keyword_changes,
        )

    def _register_trial(self, trial: ConfigTrial) -> None:
        self._trials[trial.trial_id] = trial

    def _finish_trial(self, trial: ConfigTrial) -> None:
        self._trials[trial.trial_id] = trial

    def trial_stack_for(self, config: Config) -> tuple[ConfigTrial, ...]:
        return tuple(trial for trial in _cv_trial_stack.get() if trial.config is config)

    def current_trial(self, config: Config) -> ConfigTrial | None:
        stack = self.trial_stack_for(config)
        return stack[-1] if stack else None

    def active_override(
        self, key: str, config: Config
    ) -> tuple[Any, ConfigTrial | None]:
        for trial in reversed(self.trial_stack_for(config)):
            if key in trial.changes:
                return trial.changes[key], trial
        return _UNSET, None

    def has_override(self, key: str, config: Config) -> bool:
        value, _trial = self.active_override(key, config)
        return value is not _UNSET

    def resolve_read(self, key: str, config: Config) -> tuple[Any, ConfigTrial | None]:
        override, trial = self.active_override(key, config)
        if override is not _UNSET:
            return override, trial
        return dict.__getitem__(config, key), None

    def record_read(
        self,
        key: str,
        value: Any,
        *,
        caller: Any = None,
        trial: ConfigTrial | None = None,
    ) -> ConfigRead:
        config = self._config()
        app = self.app
        if caller is None:
            caller = sys._getframe(1)
        frames = _frame_chain(caller)
        owner_record = self._resolve_owner(key, frames)
        stage, template_name, request_id = self._resolve_context(frames, app)
        if trial is None:
            trial = self.current_trial(config)

        declared = (
            owner_record is not None and key in owner_record.dependencies
        ) or bool(self._key_dependencies.get(key))
        source = _source_from_frames(frames)
        read = ConfigRead(
            sequence=next(self._sequence),
            app_name=self._app_name(),
            app_id=id(app) if app is not None else id(config),
            key=key,
            value=value,
            value_repr=_safe_repr(value),
            owner=owner_record.name if owner_record is not None else None,
            owner_id=owner_record.owner_id if owner_record is not None else None,
            stage=stage,
            template=template_name,
            request_id=request_id,
            trial_id=trial.trial_id if trial is not None else None,
            declared=declared,
            source=source,
            monotonic_ns=time.monotonic_ns(),
        )
        self._all_reads.append(read)
        if trial is not None:
            trial.records.append(read)
        else:
            self._reads.append(read)
        return read

    def _resolve_owner(self, key: str, frames: list[Any]) -> _OwnerRecord | None:
        reader = _cv_reader.get(None)
        if reader is not None:
            if reader.owner is not None:
                record = self._owner_for_object(reader.owner)
                if record is not None:
                    return record
            if reader.name is not None:
                record = self._owners_by_name.get(reader.name)
                if record is None:
                    record = _OwnerRecord(reader.name, None, None, {})
                    self._owners_by_name[reader.name] = record
                return record

        for frame in frames:
            owner_object = frame.f_locals.get("self")
            if owner_object is None:
                continue
            record = self._owner_for_object(owner_object, frame)
            if record is not None:
                return record

        key_owners = self._key_owners.get(key)
        if key_owners:
            return key_owners[-1]
        return None

    def _owner_for_object(self, obj: Any, frame: Any = None) -> _OwnerRecord | None:
        owner_id = id(obj)
        existing = self._owners_by_id.get(owner_id)
        if existing is not None:
            return existing

        app = self.app
        if app is not None:
            for extension_name, extension in app.extensions.items():
                if extension is obj:
                    return self.register_extension(obj, name=str(extension_name))

        has_declaration = bool(getattr(type(obj), "config_dependencies", ()))
        has_interface = callable(getattr(obj, "declare_config_dependencies", None))
        is_init_frame = frame is not None and frame.f_code.co_name == "init_app"
        looks_like_extension = callable(getattr(obj, "init_app", None))
        if has_declaration or has_interface or (is_init_frame and looks_like_extension):
            return self.register_extension(obj)
        return None

    def _resolve_context(
        self, frames: list[Any], app: Flask | None
    ) -> tuple[str, str | None, str | None]:
        reader = _cv_reader.get(None)
        stage_override = _cv_stage.get(None) or (
            reader.stage if reader is not None else None
        )
        template_name = _cv_template_name.get(None)

        context = _cv_app.get(None)
        for frame in frames:
            candidate = frame.f_locals.get("ctx")
            if candidate is not None and hasattr(candidate, "has_request"):
                context = candidate
                break

        is_init_frame = any(frame.f_code.co_name == "init_app" for frame in frames)

        if stage_override is not None:
            stage = stage_override
        elif template_name is not None:
            stage = STAGE_TEMPLATE
        elif is_init_frame:
            stage = STAGE_INIT
        elif context is not None and context.has_request:
            stage = STAGE_REQUEST
        elif context is not None:
            stage = STAGE_APP_CONTEXT
        elif app is not None and not getattr(app, "_got_first_request", False):
            stage = STAGE_INIT
        else:
            stage = STAGE_MANUAL

        request_id = (
            f"{id(context):x}" if context is not None and context.has_request else None
        )
        return stage, template_name, request_id

    def query(
        self,
        *,
        owner: Any = None,
        key: str | None = None,
        stage: str | None = None,
        trial_id: str | None = None,
        include_trials: bool = False,
    ) -> list[ConfigRead]:
        reads = list(self._all_reads if include_trials else self._reads)
        if owner is not None:
            if isinstance(owner, str):
                owner_name = owner
            else:
                record = self._owner_for_object(owner)
                owner_name = (
                    record.name if record is not None else self._extension_name(owner)
                )
            reads = [read for read in reads if read.owner == owner_name]
        if key is not None:
            reads = [read for read in reads if read.key == key]
        if stage is not None:
            reads = [read for read in reads if read.stage == stage]
        if trial_id is not None:
            reads = [read for read in reads if read.trial_id == trial_id]
        return reads

    def records(self, **filters: Any) -> list[ConfigRead]:
        return self.query(**filters)

    def views(
        self, *, owner: Any = None, include_trials: bool = False
    ) -> list[ConfigView]:
        reads = self.query(owner=owner, include_trials=include_trials)
        groups: dict[str, list[ConfigRead]] = {}
        owner_ids: dict[str, int | None] = {}
        for read in reads:
            name = read.owner or "<unattributed>"
            groups.setdefault(name, []).append(read)
            owner_ids[name] = read.owner_id

        views: list[ConfigView] = []
        for name, group_reads in groups.items():
            record = self._owners_by_name.get(name)
            dependency_keys = set(record.dependencies) if record is not None else set()
            dependency_keys.update(read.key for read in group_reads if read.declared)
            values: dict[str, Any] = {}
            stage_values: dict[str, dict[str, Any]] = {}
            for read in group_reads:
                values[read.key] = read.value
                stage_values.setdefault(read.stage, {})[read.key] = read.value
            views.append(
                ConfigView(
                    app_name=self._app_name(),
                    owner=name,
                    owner_id=owner_ids[name],
                    dependencies=tuple(sorted(dependency_keys)),
                    reads=tuple(group_reads),
                    values=values,
                    stage_values=stage_values,
                )
            )
        return views

    def view_for(self, owner: Any, *, include_trials: bool = False) -> ConfigView:
        views = self.views(owner=owner, include_trials=include_trials)
        if views:
            return views[0]
        name = owner if isinstance(owner, str) else self._extension_name(owner)
        return ConfigView(
            app_name=self._app_name(),
            owner=name,
            owner_id=id(owner) if not isinstance(owner, str) else None,
            dependencies=(),
            reads=(),
        )

    def export_views(self, *, json_safe: bool = False) -> list[dict[str, Any]]:
        return [view.to_dict(json_safe=json_safe) for view in self.views()]

    def reset(self) -> None:
        self._reads.clear()
        self._all_reads.clear()
        self._trials.clear()


def _frame_chain(caller: Any, limit: int = 24) -> list[Any]:
    frames: list[Any] = []
    frame = caller
    while frame is not None and len(frames) < limit:
        frames.append(frame)
        frame = frame.f_back
    return frames


def _source_from_frames(frames: list[Any]) -> ConfigReadSource | None:
    for frame in frames:
        module_name = frame.f_globals.get("__name__", "")
        if isinstance(module_name, str) and module_name.startswith("flask."):
            continue
        code = frame.f_code
        return ConfigReadSource(code.co_filename, frame.f_lineno, code.co_name)
    return None


def config_dependency(
    key: str | ConfigDependency,
    *,
    owner: str | None = None,
    stage: str | None = None,
) -> Callable[[type[_T]], type[_T]]:
    """Class decorator declaring the config keys used by an extension."""

    dependency = (
        key
        if isinstance(key, ConfigDependency)
        else ConfigDependency(key=key, owner=owner, stage=stage)
    )

    def decorate(extension_class: type[_T]) -> type[_T]:
        existing = tuple(getattr(extension_class, "config_dependencies", ()))
        filtered = tuple(
            item
            for item in existing
            if ConfigDependency.coerce(item).key != dependency.key
        )
        extension_class.config_dependencies = (*filtered, dependency)  # type: ignore[attr-defined]
        return extension_class

    return decorate


def collect_config_views(apps: Iterable[Flask]) -> list[dict[str, Any]]:
    """Collect serializable used-config views from multiple application factories."""

    views: list[dict[str, Any]] = []
    for app in apps:
        views.extend(app.config.usage.export_views(json_safe=True))
    return views


__all__ = [
    "ConfigDependency",
    "ConfigRead",
    "ConfigReadSource",
    "ConfigTrial",
    "ConfigUsageTracker",
    "ConfigView",
    "collect_config_views",
    "config_dependency",
]
