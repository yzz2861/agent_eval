# SPDX-License-Identifier: MIT

"""
Explicit metadata-driven round-trip projection for attrs class snapshots.

A *snapshot* is a plain, JSON-friendly mapping produced from an attrs instance
for remote storage (for example device-log collection).  Only fields explicitly
marked as exportable in their attrs ``metadata`` are projected, so private or
runtime-only state never leaves the process unless the caller asks for it.

The tool is intentionally explicit:

* :meth:`SnapshotProjection.project` serializes an instance to a mapping.
* :meth:`SnapshotProjection.plan` inspects a mapping against a target attrs
  class and returns a :class:`RestorePlan` with structured diagnostics for
  missing required values, unknown types and private fields that the caller
  must fill.
* :meth:`RestorePlan.build` constructs the instance through the normal
  attrs-generated ``__init__``.  Converters, default factories (including
  ``Factory(takes_self=True)`` derived defaults), validators and
  ``__attrs_post_init__`` all run exactly as for a direct constructor call;
  frozen classes are therefore constructed normally and business validation
  is never bypassed.

Type aliases (including :pep:`695` ``type`` aliases and ``Literal``), nested
attrs classes, generic containers and a :class:`TypeRegistry` for registered
type names/tags are used while restoring.  ``Attribute.kw_only`` is exposed
in the field schema and every value is passed to the constructor as a keyword,
so keyword-only fields are handled correctly.

Example::

    from attr import frozen, field
    from attr.snapshot import SnapshotProjection, EXPORT_METADATA_KEY

    @frozen
    class DeviceLog:
        device_id: str = field(metadata={EXPORT_METADATA_KEY: True})
        note: str = "ok"

    projection = SnapshotProjection()
    data = projection.project(DeviceLog("dev-1"))
    log = projection.restore(DeviceLog, data)

"""

from __future__ import annotations

import sys
import types as _types
import typing

from collections.abc import Iterable, Sequence
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from ._funcs import has as attrs_has
from ._funcs import resolve_types
from ._make import NOTHING, Attribute, Factory
from ._make import fields as attrs_fields


__all__ = [
    "EXPORT_METADATA_KEY",
    "PRIVATE_METADATA_KEY",
    "TYPE_TAG_KEY",
    "FieldSchema",
    "MissingRequiredValue",
    "PrivateFieldRequirement",
    "RestorePlan",
    "RestoreReport",
    "SnapshotProjection",
    "SnapshotProjectionError",
    "SnapshotRestoreError",
    "TypeRegistry",
    "UnknownSnapshotType",
    "UnknownTypeReference",
    "default_registry",
    "plan_snapshot",
    "project_snapshot",
    "register_snapshot_type",
    "restore_snapshot",
    "snapshot_schema",
]

#: Metadata key (inside ``field(metadata=...)``) marking an exportable field.
EXPORT_METADATA_KEY = "snapshot.export"

#: Metadata key marking a field as private/caller-managed even if its name
#: does not start with an underscore.
PRIVATE_METADATA_KEY = "snapshot.private"

#: Mapping key used for the registered type tag in polymorphic snapshots.
TYPE_TAG_KEY = "snapshot_type"

_UNSET = object()


class SnapshotProjectionError(Exception):
    """Base class for snapshot projection and restoration failures."""


class UnknownSnapshotType(SnapshotProjectionError):
    """A target type reference cannot be resolved in the type registry."""

    def __init__(
        self, reference: Any, *, available: tuple[str, ...] = ()
    ) -> None:
        self.reference = reference
        self.available = available
        known = ", ".join(available) if available else "<none registered>"
        super().__init__(
            f"Unknown snapshot type {reference!r}; registered aliases: {known}"
        )


class SnapshotRestoreError(SnapshotProjectionError):
    """Raised when a mapping cannot be turned into a valid instance."""

    def __init__(
        self,
        message: str,
        *,
        plan: RestorePlan | None = None,
        missing_required: tuple[MissingRequiredValue, ...] = (),
        unknown_types: tuple[UnknownTypeReference, ...] = (),
        private_fields: tuple[PrivateFieldRequirement, ...] = (),
    ) -> None:
        super().__init__(message)
        self.plan = plan
        self.missing_required = missing_required
        self.unknown_types = unknown_types
        self.private_fields = private_fields


@dataclass(frozen=True)
class FieldSchema:
    """Read-only projection-relevant description of one attrs field."""

    name: str
    alias: str
    type: Any
    kw_only: bool
    init: bool
    required: bool
    has_factory: bool
    exported: bool
    private: bool
    metadata: Mapping[str, Any]


@dataclass(frozen=True)
class MissingRequiredValue:
    """A required constructor field has no value in the readable mapping."""

    field: FieldSchema
    path: str
    mapping_keys: tuple[str, ...]


@dataclass(frozen=True)
class UnknownTypeReference:
    """A type reference could not be resolved to a registered/known type."""

    reference: Any
    path: str
    reason: str
    known_aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class PrivateFieldRequirement:
    """A private/non-exported field that is absent from the remote mapping."""

    field: FieldSchema
    path: str
    required: bool
    accepted_fill_keys: tuple[str, ...]


@dataclass(frozen=True)
class RestoreReport:
    """Structured findings of :meth:`SnapshotProjection.plan`."""

    target: type
    missing_required: tuple[MissingRequiredValue, ...]
    unknown_types: tuple[UnknownTypeReference, ...]
    private_fields: tuple[PrivateFieldRequirement, ...]

    @property
    def blocking(self) -> bool:
        """Whether construction cannot succeed without caller input."""
        return bool(
            self.missing_required
            or self.unknown_types
            or any(item.required for item in self.private_fields)
        )

    def render(self) -> str:
        """Return a human-readable summary of every finding."""
        lines = [f"Snapshot restore plan for {self.target.__name__}"]
        if self.missing_required:
            lines.append("Missing required values:")
            for item in self.missing_required:
                flag = " [kw-only]" if item.field.kw_only else ""
                lines.append(
                    f"  - {item.path}: field {item.field.name!r}"
                    f" (init alias {item.field.alias!r}){flag}"
                    f" keys looked up: {', '.join(item.mapping_keys)}"
                )
        if self.unknown_types:
            lines.append("Unknown types:")
            for item in self.unknown_types:
                lines.append(
                    f"  - {item.path}: {item.reference!r} ({item.reason})"
                )
                if item.known_aliases:
                    lines.append(
                        "    registered: " + ", ".join(item.known_aliases)
                    )
        if self.private_fields:
            lines.append("Private fields needing caller input:")
            for item in self.private_fields:
                state = "REQUIRED" if item.required else "defaulted"
                lines.append(
                    f"  - {item.path}: {item.field.name!r} [{state}]"
                    f" fill via {', '.join(item.accepted_fill_keys)}"
                )
        if not self.blocking:
            lines.append("No blocking problems; ready to construct.")
        return "\n".join(lines)


class TypeRegistry:
    """Registry mapping stable type aliases to attrs classes.

    The registry is used for polymorphic restoration (the ``snapshot_type``
    tag in a mapping) and for resolving type-alias/forward references that
    name a registered snapshot class.
    """

    def __init__(self) -> None:
        self._aliases: dict[str, type] = {}
        self._classes: dict[type, str] = {}

    def register(self, cls: type, alias: str | None = None) -> type:
        """Register an attrs class under *alias* (defaults to its name)."""
        if not isinstance(cls, type) or not attrs_has(cls):
            message = (
                f"{cls!r} is not an attrs class; only attrs classes can be"
                " registered as snapshot types"
            )
            raise TypeError(message)
        name = alias or cls.__name__
        existing = self._aliases.get(name)
        if existing is not None and existing is not cls:
            message = (
                f"Type alias {name!r} already registered to"
                f" {existing.__name__}"
            )
            raise ValueError(message)
        self._aliases[name] = cls
        self._classes[cls] = name
        return cls

    def resolve(self, reference: Any) -> type | None:
        """Resolve a class or registered alias/name to an attrs class."""
        if isinstance(reference, type):
            return reference if attrs_has(reference) else None
        if isinstance(reference, str):
            registered = self._aliases.get(reference)
            if registered is not None:
                return registered
            for cls in self._classes:
                if cls.__name__ == reference:
                    return cls
        return None

    def alias_for(self, cls: type) -> str | None:
        """Return the registered alias for *cls*, if any."""
        return self._classes.get(cls)

    def aliases(self) -> tuple[str, ...]:
        """Return all registered aliases in registration order."""
        return tuple(self._aliases)

    def __contains__(self, reference: object) -> bool:
        return self.resolve(reference) is not None


@dataclass
class _Node:
    """Analysis state for one target class/mapping pair."""

    target: type
    data: Mapping[str, Any]
    path: str
    args: dict[str, Any]


@dataclass(frozen=True)
class _Deferred:
    """A nested mapping whose attrs instance is built during ``build``."""

    node: _Node


@dataclass
class _Bag:
    """Accumulates diagnostics across a (possibly nested) analysis tree."""

    missing: list[MissingRequiredValue]
    unknown: list[UnknownTypeReference]
    private: list[PrivateFieldRequirement]

    @classmethod
    def create(cls) -> _Bag:
        return cls(missing=[], unknown=[], private=[])


def _unwrap_type_alias(type_hint: Any) -> Any:
    """Strip ``Annotated`` and PEP 695/``TypeAliasType`` wrappers."""
    for _ in range(16):
        origin = typing.get_origin(type_hint)
        if origin is typing.Annotated:
            type_hint = typing.get_args(type_hint)[0]
            continue
        alias_type = getattr(typing, "TypeAliasType", None)
        if alias_type is not None and isinstance(type_hint, alias_type):
            type_hint = type_hint.__value__
            continue
        if type(type_hint).__name__ == "TypeAliasType" and hasattr(
            type_hint, "__value__"
        ):
            type_hint = type_hint.__value__
            continue
        break
    return type_hint


def _is_required(attribute: Attribute) -> bool:
    return attribute.init is True and attribute.default is NOTHING


def _root_path(path: str) -> str:
    """Return the top-level field name of a dotted/bracketed path."""
    return path.replace("[", ".").split(".", 1)[0]


class RestorePlan:
    """An analyzed restoration: ready kwargs plus structured diagnostics.

    Create instances with :meth:`SnapshotProjection.plan`; do not construct
    directly.
    """

    def __init__(
        self,
        projection: SnapshotProjection,
        node: _Node,
        report: RestoreReport,
    ) -> None:
        self._projection = projection
        self._node = node
        self.report = report

    @property
    def target(self) -> type:
        return self.report.target

    @property
    def missing_required(self) -> tuple[MissingRequiredValue, ...]:
        return self.report.missing_required

    @property
    def unknown_types(self) -> tuple[UnknownTypeReference, ...]:
        return self.report.unknown_types

    @property
    def private_fields(self) -> tuple[PrivateFieldRequirement, ...]:
        return self.report.private_fields

    @property
    def ok(self) -> bool:
        """Whether the mapping alone contains everything required."""
        return not self.report.blocking

    def render(self) -> str:
        """Human-readable diagnostics for this plan."""
        return self.report.render()

    def schema(self) -> tuple[FieldSchema, ...]:
        """Field schema of the target class."""
        return self._projection.schema(self.target)

    def build(self, fills: Mapping[str, Any] | None = None) -> Any:
        """Construct the attrs instance through its normal ``__init__``.

        *fills* supplies values for private/non-exported or otherwise missing
        fields.  Keys may be either the attrs field name (for example
        ``"_ingest_token"``) or the generated init alias (``"ingest_token"``).

        Raises :class:`SnapshotRestoreError` with the aggregated diagnostics
        when required values or unknown types remain unresolved.  Construction
        itself is never bypassed, so converters and validators run.
        """
        fill_values = dict(fills or {})
        working_args = dict(self._node.args)
        filled_names: set[str] = set()
        filled_aliases: set[str] = set()

        for key, value in fill_values.items():
            attribute = self._projection._resolve_fill_field(self.target, key)
            if attribute is None:
                valid_keys = [a.name for a in attrs_fields(self.target)]
                message = (
                    f"Unknown fill key {key!r} on {self.target.__name__}; "
                    f"expected a field name or init alias: {valid_keys}"
                )
                raise SnapshotProjectionError(message)
            working_args[attribute.alias] = value
            filled_names.add(attribute.name)
            filled_aliases.add(attribute.alias)

        missing, private_needed, unknown = self._remaining_problems(
            filled_names, filled_aliases
        )
        if missing or private_needed or unknown:
            report = RestoreReport(
                target=self.target,
                missing_required=tuple(missing),
                unknown_types=tuple(unknown),
                private_fields=tuple(private_needed),
            )
            raise SnapshotRestoreError(
                report.render(),
                plan=self,
                missing_required=tuple(missing),
                unknown_types=tuple(unknown),
                private_fields=tuple(private_needed),
            )

        kwargs = _materialize_args(working_args)
        return self.target(**kwargs)

    def _remaining_problems(
        self,
        filled_names: set[str],
        filled_aliases: set[str],
    ) -> tuple[
        list[MissingRequiredValue],
        list[PrivateFieldRequirement],
        list[UnknownTypeReference],
    ]:
        def satisfied(schema: FieldSchema) -> bool:
            return (
                schema.name in filled_names or schema.alias in filled_aliases
            )

        missing = [
            item
            for item in self.report.missing_required
            if not satisfied(item.field)
        ]
        private_needed = [
            item
            for item in self.report.private_fields
            if item.required and not satisfied(item.field)
        ]
        unknown = [
            item
            for item in self.report.unknown_types
            if _root_path(item.path) not in filled_names
        ]
        return missing, private_needed, unknown


def _materialize_args(args: Mapping[str, Any]) -> dict[str, Any]:
    return {key: _materialize_value(value) for key, value in args.items()}


def _materialize_value(value: Any) -> Any:
    if isinstance(value, _Deferred):
        node = value.node
        kwargs = _materialize_args(node.args)
        return node.target(**kwargs)
    if isinstance(value, list):
        return [_materialize_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_materialize_value(item) for item in value)
    if isinstance(value, dict):
        return {key: _materialize_value(item) for key, item in value.items()}
    return value


class SnapshotProjection:
    """Explicit round-trip projector for attrs class snapshots.

    Parameters
    ----------
    registry:
        :class:`TypeRegistry` used for registered type names and tags.  A
        fresh registry is created when omitted.
    export_metadata_key:
        Metadata key whose truthy value marks a field as exportable.
    export_predicate:
        Optional callable ``(Attribute) -> bool`` overriding the metadata
        marker entirely.
    type_tag_key:
        Mapping key carrying the registered polymorphic type tag.
    emit_type_tag:
        Whether :meth:`project` adds the registered alias as a type tag.
    resolve_types:
        Whether to resolve string annotations via ``attr.resolve_types`` before
        inspecting field types.
    """

    def __init__(
        self,
        registry: TypeRegistry | None = None,
        *,
        export_metadata_key: str = EXPORT_METADATA_KEY,
        export_predicate: Callable[[Attribute], bool] | None = None,
        type_tag_key: str = TYPE_TAG_KEY,
        emit_type_tag: bool = True,
        resolve_annotations: bool = True,
    ) -> None:
        self.registry = registry if registry is not None else TypeRegistry()
        self.export_metadata_key = export_metadata_key
        self._export_predicate = export_predicate
        self.type_tag_key = type_tag_key
        self.emit_type_tag = emit_type_tag
        self.resolve_annotations = resolve_annotations

    # -- schema / metadata -------------------------------------------------

    def schema(self, cls: type) -> tuple[FieldSchema, ...]:
        """Return the projection schema (metadata, alias, kw_only, ...)."""
        self._ensure_resolved(cls)
        return tuple(
            self._field_schema(attribute) for attribute in attrs_fields(cls)
        )

    def _field_schema(self, attribute: Attribute) -> FieldSchema:
        return FieldSchema(
            name=attribute.name,
            alias=attribute.alias,
            type=_unwrap_type_alias(attribute.type),
            kw_only=bool(attribute.kw_only),
            init=attribute.init is True,
            required=_is_required(attribute),
            has_factory=isinstance(attribute.default, Factory),
            exported=self._is_exported(attribute),
            private=self._is_private(attribute),
            metadata=dict(attribute.metadata),
        )

    def _ensure_resolved(self, cls: type) -> None:
        if not self.resolve_annotations:
            return
        try:
            resolve_types(cls)
        except NameError:
            # One bad forward reference makes get_type_hints fail for the whole
            # class; resolve the remaining string hints field by field so that
            # primitives/known aliases are not mistaken for unknown types.
            pass
        else:
            return

        module = sys.modules.get(getattr(cls, "__module__", ""))
        globalns = dict(getattr(module, "__dict__", {})) if module else {}
        for attribute in attrs_fields(cls):
            hint = attribute.type
            if not isinstance(hint, str):
                continue
            resolved = self._eval_string_hint(hint, globalns)
            if not isinstance(resolved, str):
                object.__setattr__(
                    attribute, "type", _unwrap_type_alias(resolved)
                )

    @staticmethod
    def _eval_string_hint(hint: str, globalns: dict[str, Any]) -> Any:
        """Best-effort evaluation of a leftover string annotation."""
        try:
            return eval(hint, globalns, {})
        except Exception:  # noqa: BLE001 - annotation may name missing refs
            # Leave the raw reference; planning reports it as unknown.
            return hint

    def _is_exported(self, attribute: Attribute) -> bool:
        if self._export_predicate is not None:
            return bool(self._export_predicate(attribute))
        return bool(attribute.metadata.get(self.export_metadata_key, False))

    def _is_private(self, attribute: Attribute) -> bool:
        if attribute.name.startswith("_"):
            return True
        return bool(attribute.metadata.get(PRIVATE_METADATA_KEY, False))

    def _resolve_fill_field(self, cls: type, key: str) -> Attribute | None:
        for attribute in attrs_fields(cls):
            if key in (attribute.name, attribute.alias):
                return attribute
        return None

    # -- export ------------------------------------------------------------

    def project(self, instance: Any) -> dict[str, Any]:
        """Project an attrs instance to a plain readable mapping.

        Only export-marked fields are included.  Nested attrs instances,
        mappings and containers are projected recursively.  The mapping is
        JSON-friendly (attrs values are expected to already be normalized by
        their converters).
        """
        if not attrs_has(type(instance)):
            message = (
                f"{instance!r} is not an attrs instance; project() expects one"
            )
            raise TypeError(message)
        cls = type(instance)
        self._ensure_resolved(cls)
        projected: dict[str, Any] = {}
        for attribute in attrs_fields(cls):
            if not self._is_exported(attribute):
                continue
            value = getattr(instance, attribute.name)
            projected[attribute.name] = self._project_value(value)
        if self.emit_type_tag:
            alias = self.registry.alias_for(cls)
            if alias is not None:
                projected[self.type_tag_key] = alias
        return projected

    def _project_value(self, value: Any) -> Any:
        if attrs_has(type(value)):
            return self.project(value)
        if isinstance(value, MappingABC):
            return {
                str(key): self._project_value(item)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple, set, frozenset)):
            return [self._project_value(item) for item in value]
        return value

    # -- import / planning -------------------------------------------------

    def plan(
        self,
        target: type | str,
        data: Mapping[str, Any],
    ) -> RestorePlan:
        """Analyze *data* against *target* without constructing anything.

        *target* may be an attrs class or a registered alias string.  The
        returned :class:`RestorePlan` exposes structured diagnostics and
        can build the instance (optionally with caller fills).
        """
        cls = self._coerce_target(target)
        if not isinstance(data, MappingABC):
            message = "snapshot data must be a mapping"
            raise TypeError(message)
        self._ensure_resolved(cls)
        bag = _Bag.create()
        node = _Node(target=cls, data=data, path="", args={})
        self._analyze_node(node, bag)
        report = RestoreReport(
            target=cls,
            missing_required=tuple(bag.missing),
            unknown_types=tuple(bag.unknown),
            private_fields=tuple(bag.private),
        )
        return RestorePlan(self, node, report)

    def restore(
        self,
        target: type | str,
        data: Mapping[str, Any],
        fills: Mapping[str, Any] | None = None,
    ) -> Any:
        """Plan and immediately build an instance; raises on unresolved issues."""
        return self.plan(target, data).build(fills)

    def _coerce_target(self, target: type | str) -> type:
        if isinstance(target, str):
            cls = self.registry.resolve(target)
            if cls is None:
                raise UnknownSnapshotType(
                    target, available=self.registry.aliases()
                )
            return cls
        if not isinstance(target, type) or not attrs_has(target):
            message = (
                "target must be an attrs class or registered alias, got "
                f"{target!r}"
            )
            raise SnapshotProjectionError(message)
        return target

    def _analyze_node(self, node: _Node, bag: _Bag) -> None:
        cls = node.target
        self._ensure_resolved(cls)
        for attribute in attrs_fields(cls):
            field_path = (
                attribute.name
                if not node.path
                else f"{node.path}.{attribute.name}"
            )
            schema = self._field_schema(attribute)
            keys = tuple(dict.fromkeys((attribute.name, attribute.alias)))
            key, raw_value = self._lookup(data=node.data, keys=keys)

            if key is not _UNSET:
                node.args[attribute.alias] = self._decode_value(
                    attribute.type,
                    raw_value,
                    field_path,
                    bag,
                )
                continue

            if self._is_private(attribute):
                bag.private.append(
                    PrivateFieldRequirement(
                        field=schema,
                        path=field_path,
                        required=_is_required(attribute),
                        accepted_fill_keys=keys,
                    )
                )

            if _is_required(attribute) and not self._is_private(attribute):
                bag.missing.append(
                    MissingRequiredValue(
                        field=schema,
                        path=field_path,
                        mapping_keys=keys,
                    )
                )

    @staticmethod
    def _lookup(
        data: Mapping[str, Any], keys: tuple[str, ...]
    ) -> tuple[str | object, Any]:
        for key in keys:
            if key in data:
                return key, data[key]
        return _UNSET, None

    def _defer(
        self,
        cls: type,
        value: Mapping[str, Any],
        path: str,
        bag: _Bag,
    ) -> _Deferred:
        node = _Node(target=cls, data=value, path=path, args={})
        self._analyze_node(node, bag)
        return _Deferred(node=node)

    def _record_unknown(
        self,
        reference: Any,
        path: str,
        reason: str,
        bag: _Bag,
    ) -> None:
        bag.unknown.append(
            UnknownTypeReference(
                reference=reference,
                path=path,
                reason=reason,
                known_aliases=self.registry.aliases(),
            )
        )

    def _decode_value(  # noqa: PLR0911 - explicit type dispatch
        self,
        type_hint: Any,
        value: Any,
        path: str,
        bag: _Bag,
    ) -> Any:
        if value is None:
            return None
        if attrs_has(type(value)):
            # Already an attrs instance (e.g. caller-supplied nested object).
            return value

        hint = _unwrap_type_alias(type_hint)

        if isinstance(hint, str):
            registered = self.registry.resolve(hint)
            if registered is not None and isinstance(value, MappingABC):
                return self._defer(registered, value, path, bag)
            self._record_unknown(
                hint,
                path,
                "unresolved type reference; not a registered snapshot type",
                bag,
            )
            return value

        if isinstance(hint, type) and attrs_has(hint):
            if isinstance(value, MappingABC):
                return self._defer(hint, value, path, bag)
            return value

        origin = typing.get_origin(hint)
        args = typing.get_args(hint)

        if origin is typing.Literal:
            return value

        if origin is typing.Union or (
            _types.UnionType is not None and origin is _types.UnionType
        ):
            return self._decode_union(hint, args, value, path, bag)

        if origin in _CONTAINER_ORIGINS:
            element_type = args[0] if args else Any
            if isinstance(value, (list, tuple, set, frozenset)):
                return [
                    self._decode_value(
                        element_type, item, f"{path}[{index}]", bag
                    )
                    for index, item in enumerate(value)
                ]
            return value

        if origin in _MAPPING_ORIGINS:
            value_type = args[1] if len(args) >= 2 else Any
            if isinstance(value, MappingABC):
                return {
                    str(key): self._decode_value(
                        value_type, item, f"{path}.{key}", bag
                    )
                    for key, item in value.items()
                }
            return value

        return value

    def _decode_union(
        self,
        hint: Any,
        args: tuple[Any, ...],
        value: Any,
        path: str,
        bag: _Bag,
    ) -> Any:
        members = [_unwrap_type_alias(arg) for arg in args]
        attrs_members = [
            member
            for member in members
            if isinstance(member, type) and attrs_has(member)
        ]

        if isinstance(value, MappingABC):
            tag = value.get(self.type_tag_key)
            if tag is not None:
                tagged = self.registry.resolve(tag)
                if tagged is None:
                    self._record_unknown(
                        tag,
                        path,
                        f"type tag {tag!r} is not registered",
                        bag,
                    )
                    return value
                return self._defer(tagged, value, path, bag)

            if len(attrs_members) == 1:
                return self._defer(attrs_members[0], value, path, bag)
            if len(attrs_members) > 1:
                self._record_unknown(
                    hint,
                    path,
                    "ambiguous union of registered types; add a "
                    f"{self.type_tag_key!r} tag",
                    bag,
                )
                return value

        return value


_CONTAINER_ORIGINS = {
    list,
    tuple,
    set,
    frozenset,
    Sequence,
    Iterable,
}
_MAPPING_ORIGINS = {dict, MappingABC}


# ---------------------------------------------------------------------------
# Module-level default registry/projection and convenience functions.
# ---------------------------------------------------------------------------

default_registry = TypeRegistry()
default_projection = SnapshotProjection(default_registry)


def register_snapshot_type(cls: type, alias: str | None = None) -> type:
    """Register *cls* in the module-level default :class:`TypeRegistry`."""
    return default_registry.register(cls, alias)


def project_snapshot(instance: Any) -> dict[str, Any]:
    """Project *instance* with the default :class:`SnapshotProjection`."""
    return default_projection.project(instance)


def plan_snapshot(target: type | str, data: Mapping[str, Any]) -> RestorePlan:
    """Plan a restore with the default :class:`SnapshotProjection`."""
    return default_projection.plan(target, data)


def restore_snapshot(
    target: type | str,
    data: Mapping[str, Any],
    fills: Mapping[str, Any] | None = None,
) -> Any:
    """Restore an instance with the default :class:`SnapshotProjection`."""
    return default_projection.restore(target, data, fills)


def snapshot_schema(cls: type) -> tuple[FieldSchema, ...]:
    """Return the field schema for *cls* using the default projection."""
    return default_projection.schema(cls)
