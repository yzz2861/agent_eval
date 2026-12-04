# SPDX-License-Identifier: MIT

"""
Compose fields from multiple attrs classes into a single new class.

The composition is explicit: `compose_plan` merges the declarations, records
where every field came from, and validates the result *before* any class is
built.  The returned `ComposePlan` is callable and delegates the actual class
creation to `attrs.make_class`.
"""

from __future__ import annotations

from typing import Any

from ._funcs import has
from ._make import NOTHING, Attribute, attrib, fields, make_class
from ._next_gen import field, frozen
from .exceptions import ComposeConflictError, NotAnAttrsClassError


__all__ = [
    "ComposePlan",
    "ComposedField",
    "FieldRedefinition",
    "compose_plan",
]


def _class_id(cls: type) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"


def _same_value(left: Any, right: Any) -> bool:
    if left is right:
        return True
    try:
        return bool(left == right)
    except Exception:  # noqa: BLE001
        return False


#: Attribute properties that must agree for a redefinition to be compatible.
_COMPATIBILITY_PROPERTIES = (
    "default",
    "validator",
    "converter",
    "type",
    "repr",
    "eq",
    "eq_key",
    "order",
    "order_key",
    "hash",
    "init",
    "kw_only",
    "on_setattr",
    "alias",
)


def _incompatible_properties(first: Attribute, second: Attribute) -> list[str]:
    return [
        name
        for name in _COMPATIBILITY_PROPERTIES
        if not _same_value(getattr(first, name), getattr(second, name))
    ]


def _attribute_to_attrib(a: Attribute) -> Any:
    """
    Rebuild an `attr.ib` from a resolved `Attribute`, so it can be passed
    on to `make_class`.
    """
    return attrib(
        default=a.default,
        validator=a.validator,
        repr=a.repr,
        hash=a.hash,
        init=a.init,
        metadata=dict(a.metadata),
        type=a.type,
        converter=a.converter,
        kw_only=a.kw_only,
        eq=a.eq_key if a.eq_key is not None else a.eq,
        order=a.order_key if a.order_key is not None else a.order,
        on_setattr=a.on_setattr,
        alias=a.alias,
    )


def _check_alias_collisions(merged: list[ComposedField]) -> None:
    seen: dict[str, ComposedField] = {}
    for composed in merged:
        attribute = composed.attribute
        if not attribute.init:
            continue
        other = seen.get(attribute.alias)
        if other is not None:
            msg = (
                f"Alias {attribute.alias!r} of field {attribute.name!r} from "
                f"{_class_id(composed.origin)} collides with field "
                f"{other.name!r} from {_class_id(other.origin)}: both would "
                "bind the same __init__ parameter."
            )
            raise ComposeConflictError(msg)
        seen[attribute.alias] = composed


def _check_default_order(merged: list[ComposedField]) -> None:
    defaulted: ComposedField | None = None
    for composed in merged:
        attribute = composed.attribute
        if not attribute.init or attribute.kw_only:
            continue
        if defaulted is not None and attribute.default is NOTHING:
            msg = (
                f"Mandatory field {attribute.name!r} from "
                f"{_class_id(composed.origin)} follows field "
                f"{defaulted.name!r} from {_class_id(defaulted.origin)} "
                "which has a default. Reorder the parts, give the field a "
                "default, or make it keyword-only."
            )
            raise ComposeConflictError(msg)
        if defaulted is None and attribute.default is not NOTHING:
            defaulted = composed


@frozen
class ComposedField:
    """
    One field of a `ComposePlan`, together with its provenance.

    .. versionadded:: 26.2.0
    """

    name: str
    attribute: Attribute
    origin: type
    redefined_from: tuple[type, ...] = field(factory=tuple)


@frozen
class FieldRedefinition:
    """
    A compatible redefinition: *current* re-declared the field *name* that
    *previous* had already declared, with identical settings.

    .. versionadded:: 26.2.0
    """

    name: str
    previous: type
    current: type


@frozen
class ComposePlan:
    """
    An explicit, inspectable plan for composing several attrs classes into
    one new class.

    Instances are created by `compose_plan` and are *callable*: calling the
    plan (or using `ComposePlan.build`) delegates to `attrs.make_class`
    and returns the new class.

    .. versionadded:: 26.2.0
    """

    name: str
    parts: tuple[type, ...]
    fields: tuple[ComposedField, ...]
    redefinitions: tuple[FieldRedefinition, ...]
    slots: bool

    @property
    def field_sources(self) -> dict[str, type]:
        """
        A dict mapping each field name to the class that (last) declared it.
        """
        return {f.name: f.origin for f in self.fields}

    @property
    def parameters(self) -> tuple[str, ...]:
        """
        The ``__init__`` parameter names (aliases) that the composed class
        will accept, in signature order.
        """
        init_attrs = [f.attribute for f in self.fields if f.attribute.init]
        positional = [a.alias for a in init_attrs if not a.kw_only]
        keyword = [a.alias for a in init_attrs if a.kw_only]
        return (*positional, *keyword)

    def source_of(self, name: str) -> type:
        """
        Return the class that (last) declared the field *name*.
        """
        for composed in self.fields:
            if composed.name == name:
                return composed.origin
        msg = f"{self.name!r} has no field named {name!r}"
        raise KeyError(msg)

    def build(self, **attributes_arguments: Any) -> type:
        """
        Build the composed class by delegating to `attrs.make_class`.

        Additional keyword arguments are passed through to
        `attrs.make_class` (and from there to `attr.s`).
        """
        cls_dict = {
            composed.name: _attribute_to_attrib(composed.attribute)
            for composed in self.fields
        }
        return make_class(
            self.name, cls_dict, slots=self.slots, **attributes_arguments
        )

    def __call__(self, **attributes_arguments: Any) -> type:
        return self.build(**attributes_arguments)


def compose_plan(
    name: str, *parts: type, slots: bool | None = None
) -> ComposePlan:
    """
    Create an explicit plan for composing the fields of *parts* into a new
    class called *name*.

    Every part must be an attrs class.  Fields are merged in declaration
    order; a field that is re-declared by a later part must be *compatible*
    (identical settings) and is recorded in `ComposePlan.redefinitions`.

    Before the plan is returned, the merged declarations are validated:

    - no mandatory field may follow a field with a default (unless it is
      keyword-only),
    - two different fields must not share the same ``__init__`` alias,
    - if *slots* is not passed, all parts must agree on using slots.

    Conflicts raise `attrs.exceptions.ComposeConflictError` naming both
    fields and the classes they came from.

    The plan itself performs no class creation -- call it (or
    `ComposePlan.build`) to delegate to `attrs.make_class`.

    .. versionadded:: 26.2.0
    """
    if not parts:
        msg = "compose_plan() requires at least one attrs class."
        raise ValueError(msg)

    for part in parts:
        if not isinstance(part, type) or not has(part):
            msg = f"compose_plan() parts must be attrs classes, got {part!r}."
            raise NotAnAttrsClassError(msg)

    if slots is None:
        slots_flags = {hasattr(part, "__slots__") for part in parts}
        if len(slots_flags) > 1:
            slotted = ", ".join(
                _class_id(p) for p in parts if hasattr(p, "__slots__")
            )
            unslotted = ", ".join(
                _class_id(p) for p in parts if not hasattr(p, "__slots__")
            )
            msg = (
                f"Parts disagree on slots: {slotted} use slots but "
                f"{unslotted} do not. Pass slots= explicitly to compose "
                "them anyway."
            )
            raise ComposeConflictError(msg)
        slots = slots_flags.pop()

    merged: list[ComposedField] = []
    positions: dict[str, int] = {}
    redefinitions: list[FieldRedefinition] = []

    for part in parts:
        for attribute in fields(part):
            position = positions.get(attribute.name)
            if position is None:
                positions[attribute.name] = len(merged)
                merged.append(
                    ComposedField(attribute.name, attribute, part, ())
                )
                continue

            existing = merged[position]
            differences = _incompatible_properties(
                existing.attribute, attribute
            )
            if differences:
                details = ", ".join(
                    f"{prop} differs "
                    f"({getattr(existing.attribute, prop)!r} != "
                    f"{getattr(attribute, prop)!r})"
                    for prop in differences
                )
                msg = (
                    f"Field {attribute.name!r} from {_class_id(part)} "
                    f"conflicts with field {existing.name!r} from "
                    f"{_class_id(existing.origin)}: {details}."
                )
                raise ComposeConflictError(msg)

            redefinitions.append(
                FieldRedefinition(attribute.name, existing.origin, part)
            )
            merged[position] = ComposedField(
                attribute.name,
                attribute,
                part,
                (*existing.redefined_from, existing.origin),
            )

    _check_alias_collisions(merged)
    _check_default_order(merged)

    return ComposePlan(
        name=name,
        parts=tuple(parts),
        fields=tuple(merged),
        redefinitions=tuple(redefinitions),
        slots=slots,
    )
