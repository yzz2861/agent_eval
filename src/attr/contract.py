# SPDX-License-Identifier: MIT

"""
Explicit value contract projection for attrs classes.

When a service rolls out two versions of a device-state object, a queue that
uses the objects as deduplication keys has to answer a concrete question: do
the two versions project to the same key for eq/hash (and, if the queue also
orders them, for order)?

This module makes the comparison contract explicit instead of relying on the
generated dunder methods (which deliberately require both operands to be of
the exact same class):

- ValueContract projects an attrs class fields onto the three comparison
  dimensions eq, hash and order. Every dimension records exactly which fields
  are selected and which key strategy is used.
- Custom key callables must declare their compatibility via KeyStrategy /
  declared_key. A bare function or lambda is rejected with UndeclaredKeyError
  because it cannot state which key semantics it shares across versions.
- compare_contracts reconciles two versions (including custom case mappings
  and same-named inherited fields) and returns a CompatibilityReport. Every
  conflict is tagged with the comparison dimension (eq, hash or order) and
  the canonical field name.

Typical usage:

    v1 = ValueContract(DeviceStateV1, case_map=normalize_name)
    v2 = ValueContract(DeviceStateV2, case_map=normalize_name)
    report = compare_contracts(v1, v2)
    if not report.compatible:
        report.assert_compatible()  # raises ContractConflictError

    queue = DedupKeyQueue.for_report(report)
    queue.add(DeviceStateV1(...))
    queue.add(DeviceStateV2(...))  # recognized as the same dedup key
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import Any

from ._make import Attribute, fields


#: Equality dimension: fields participating in generated __eq__.
EQ = "eq"
#: Hash dimension: fields participating in generated __hash__.
HASH = "hash"
#: Ordering dimension: fields participating in generated __lt__ etc.
ORDER = "order"

#: All comparison dimensions, in the order they are reported.
DIMENSIONS: tuple[str, ...] = (EQ, HASH, ORDER)

#: Dimensions that define deduplication identity (equality + hashing).
DEDUP_DIMENSIONS: tuple[str, ...] = (EQ, HASH)

_NEWLINE = chr(10)


def _validate_dimension(dimension: str) -> str:
    if dimension not in DIMENSIONS:
        msg = (
            f"Unknown comparison dimension {dimension!r}. "
            f"Expected one of {DIMENSIONS}."
        )
        raise ContractDefinitionError(msg)
    return dimension


class ContractError(Exception):
    """Base class for all value-contract errors."""


class ContractDefinitionError(ContractError):
    """A value contract cannot be declared or projected.

    This covers non-attrs classes, invalid mappings/dimensions and key values
    that are neither KeyStrategy instances nor callables.
    """


class UndeclaredKeyError(ContractDefinitionError):
    """A custom key function was supplied without a compatibility declaration.

    Bare functions and lambdas carry no statement about which key semantics
    they implement, so two service versions cannot prove they project to the
    same dedup key. Wrap the function with declared_key or construct a
    KeyStrategy with an explicit name/compat declaration.
    """

    def __init__(
        self,
        func: Callable[..., Any],
        *,
        field: str | None = None,
        dimension: str | None = None,
    ) -> None:
        self.func = func
        self.field = field
        self.dimension = dimension
        location = f" for field {field!r}" if field is not None else ""
        dimension_info = (
            f" on the {dimension!r} dimension" if dimension is not None else ""
        )
        msg = (
            f"Custom key {func!r}{location}{dimension_info} is a bare callable "
            "and cannot declare compatibility across object versions. Wrap it "
            "with @declared_key or build a KeyStrategy(name=..., compat=...) so "
            "the contract can state the shared key semantics."
        )
        super().__init__(msg)


class ContractConflict(ContractError):
    """A single conflict located on one comparison dimension and field.

    Instances are both report records and exceptions: strict entry points
    raise the first conflict (or a ContractConflictError aggregate). The
    dimension attribute is always one of eq, hash or order; field is the
    reconciled canonical field name.
    """

    def __init__(
        self,
        dimension: str | None = None,
        field: str | None = None,
        kind: str = "conflict",
        message: str | None = None,
        *,
        left: ContractEntry | None = None,
        right: ContractEntry | None = None,
        conflicts: Sequence[ContractConflict] | None = None,
    ) -> None:
        self.dimension: str | None = (
            _validate_dimension(dimension) if dimension is not None else None
        )
        self.field = field
        self.kind = kind
        self.left = left
        self.right = right
        self.conflicts: tuple[ContractConflict, ...] = (
            tuple(conflicts) if conflicts is not None else (self,)
        )
        if message is None:
            if conflicts:
                lines = [
                    f"[{item.dimension}] {item.kind}: {item.field}"
                    for item in self.conflicts
                ]
                message = (
                    "Value contracts are not compatible:"
                    + _NEWLINE
                    + "  "
                    + (_NEWLINE + "  ").join(lines)
                )
            else:
                message = (
                    f"[{self.dimension}] {self.kind} on field {self.field!r}"
                )
        super().__init__(message)

    def as_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            "field": self.field,
            "kind": self.kind,
            "message": str(self),
        }


class ContractConflictError(ContractConflict):
    """Raised by strict checks when one or more conflicts were found.

    It is a ContractConflict itself (so pytest.raises(ContractConflict)
    keeps working) and exposes all records via conflicts.
    """

    def __init__(self, conflicts: Sequence[ContractConflict]) -> None:
        conflict_tuple = tuple(conflicts)
        if not conflict_tuple:
            msg = "ContractConflictError requires at least one conflict"
            raise ContractDefinitionError(msg)
        first = conflict_tuple[0]
        super().__init__(
            first.dimension,
            first.field,
            "incompatible_contract",
            conflicts=conflict_tuple,
        )


# Common aliases for the conflict surface.
ContractCompatibilityError = ContractConflictError
IncompatibleContractError = ContractConflictError
CompatibilityError = ContractConflictError
DimensionConflict = ContractConflict


class KeyStrategy:
    """A value key callable carrying an explicit compatibility declaration.

    Two strategies are considered the same contract key when they share the
    stable name (or an equal declaration), or when they explicitly list each
    other in compatible_with. Bare callables are rejected by the contract
    builder because they lack this declaration.
    """

    __slots__ = ("_func", "compatible_with", "declaration", "name")

    def __init__(
        self,
        func: Callable[..., Any] | None = None,
        *,
        name: str | None = None,
        compat: Mapping[str, Any] | None = None,
        declaration: Mapping[str, Any] | None = None,
        compatible_with: Sequence[str] = (),
    ) -> None:
        if func is not None and not callable(func):
            msg = "KeyStrategy requires a callable key function"
            raise TypeError(msg)
        self._func = func
        self.name = name or getattr(func, "__name__", None) or "key"

        declared: dict[str, Any] = {"name": self.name}
        if declaration:
            declared.update(declaration)
        if compat:
            existing = declared.get("compat")
            if isinstance(existing, Mapping):
                merged = dict(existing)
                merged.update(compat)
                declared["compat"] = merged
            else:
                declared["compat"] = dict(compat)
        self.declaration: Mapping[str, Any] = MappingProxyType(declared)
        self.compatible_with: frozenset[str] = frozenset(compatible_with)

    @property
    def key_id(self) -> str:
        """Stable identifier used when matching strategies across versions."""
        return str(self.declaration.get("id", self.name))

    def __call__(self, value: Any) -> Any:
        if self._func is None:
            return value
        return self._func(value)

    def is_compatible_with(self, other: KeyStrategy | None) -> bool:
        """Whether this strategy declares compatible semantics with other."""
        if other is None:
            return False
        if self is other or self.key_id == other.key_id:
            return True
        if self.declaration == other.declaration:
            return True
        return (
            other.name in self.compatible_with
            and self.name in other.compatible_with
        )

    def __repr__(self) -> str:
        return f"<KeyStrategy name={self.name!r}>"


def declared_key(
    func: Callable[..., Any] | None = None,
    *,
    name: str | None = None,
    compat: Mapping[str, Any] | None = None,
    declaration: Mapping[str, Any] | None = None,
    compatible_with: Sequence[str] = (),
) -> KeyStrategy | Callable[[Callable[..., Any]], KeyStrategy]:
    """Declare a custom key function as a compatibility-aware KeyStrategy.

    Supports both @declared_key and
    @declared_key(name="...", compat={...}).
    """

    def wrap(wrapped: Callable[..., Any]) -> KeyStrategy:
        return KeyStrategy(
            wrapped,
            name=name,
            compat=compat,
            declaration=declaration,
            compatible_with=compatible_with,
        )

    if func is not None:
        if not callable(func):
            msg = "declared_key can only decorate callables"
            raise TypeError(msg)
        return wrap(func)
    return wrap


def _identity(value: Any) -> Any:
    return value


#: Identity key: the raw field value (the default attrs behavior).
identity_key = KeyStrategy(
    _identity, name="identity", compat={"kind": "identity"}
)
#: Case-fold normalization (e.g. "DeviceID"/"deviceid").
casefold_key = KeyStrategy(
    str.casefold, name="casefold", compat={"normalization": "casefold"}
)
#: Lower-case normalization.
lower_key = KeyStrategy(
    str.lower, name="lower", compat={"normalization": "lower"}
)
#: Upper-case normalization.
upper_key = KeyStrategy(
    str.upper, name="upper", compat={"normalization": "upper"}
)

CASE_KEY_PRESETS: Mapping[str, Callable[[str], str]] = MappingProxyType(
    {
        "identity": _identity,
        "lower": str.lower,
        "upper": str.upper,
        "casefold": str.casefold,
    }
)


def case_key(mode: str) -> KeyStrategy:
    """Return a declared case-normalization KeyStrategy for mode."""
    try:
        func = CASE_KEY_PRESETS[mode]
    except KeyError as exc:
        msg = (
            f"Unknown case key mode {mode!r}; "
            f"expected one of {tuple(CASE_KEY_PRESETS)}."
        )
        raise ContractDefinitionError(msg) from exc
    return KeyStrategy(
        func, name=f"case:{mode}", compat={"normalization": mode}
    )


def value_mapping_key(
    mapping: Mapping[Any, Any],
    *,
    name: str = "value-mapping",
    default: Any = None,
    use_default: bool = False,
) -> KeyStrategy:
    """Declare a key that maps field values through an explicit mapping."""
    frozen_mapping = MappingProxyType(dict(mapping))

    def apply_mapping(value: Any) -> Any:
        if value in frozen_mapping:
            return frozen_mapping[value]
        if use_default:
            return default
        return value

    return KeyStrategy(
        apply_mapping,
        name=name,
        compat={"kind": "value-mapping", "mapping": dict(frozen_mapping)},
    )


def coerce_key(
    key: Any,
    *,
    field: str | None = None,
    dimension: str | None = None,
) -> KeyStrategy | None:
    """Normalize a user-supplied key into a KeyStrategy.

    None means the identity key. KeyStrategy instances pass through.
    Bare callables are rejected with UndeclaredKeyError.
    """
    if key is None:
        return None
    if isinstance(key, KeyStrategy):
        return key
    marker = getattr(key, "__attrs_value_contract_key__", None)
    if isinstance(marker, KeyStrategy):
        return marker
    if callable(key):
        raise UndeclaredKeyError(key, field=field, dimension=dimension)
    msg = (
        f"Key for field {field!r} must be a callable or KeyStrategy, got "
        f"{type(key).__name__!r}"
    )
    raise ContractDefinitionError(msg)


def _coerce_key_map(
    mapping: Mapping[str, Any] | None,
) -> dict[str, KeyStrategy]:
    if mapping is None:
        return {}
    if not isinstance(mapping, Mapping):
        msg = "Key overrides must be a mapping of field name to key strategy"
        raise ContractDefinitionError(msg)
    return {
        str(field_name): coerce_key(key, field=str(field_name))
        for field_name, key in mapping.items()
    }


def _coerce_name_mapper(case_map: Any) -> Callable[[str], str] | None:
    """Normalize a custom case mapping specification into a callable.

    Accepted forms:

    - None: exact field names are used.
    - A preset string (lower/upper/casefold/identity).
    - A callable (str) -> str (the custom case mapping).
    - A Mapping[str, str] used as an explicit rename table.
    """
    if case_map is None:
        return None
    if isinstance(case_map, str):
        try:
            return CASE_KEY_PRESETS[case_map]
        except KeyError as exc:
            msg = (
                f"Unknown case mapping {case_map!r}; expected a preset of "
                f"{tuple(CASE_KEY_PRESETS)} or a callable/mapping."
            )
            raise ContractDefinitionError(msg) from exc
    if isinstance(case_map, Mapping):
        rename = dict(case_map)

        def apply_rename(name: str, table: Mapping[str, str] = rename) -> str:
            return table.get(name, name)

        return apply_rename
    if callable(case_map):
        return case_map
    msg = (
        "case_map must be a preset string, a callable or a mapping, got "
        f"{type(case_map).__name__!r}"
    )
    raise ContractDefinitionError(msg)


def _resolve_origin(cls: type, field_name: str) -> type | None:
    """Find the class that actually declares field_name in cls MRO.

    attrs keeps an evolved, inherited=True copy on subclasses; the first MRO
    class whose own __attrs_attrs__ contains the field with inherited=False is
    the declarer (so same-name overrides are attributed to the overriding
    class).
    """
    for base in cls.__mro__:
        attrs_tuple = getattr(base, "__attrs_attrs__", None)
        if not attrs_tuple:
            continue
        for attribute in attrs_tuple:
            if attribute.name == field_name and not attribute.inherited:
                return base
    return None


def _as_name_set(value: Sequence[str] | str | None) -> frozenset[str]:
    """Coerce an exclude/include specification into a frozenset of names."""
    if value is None:
        return frozenset()
    if isinstance(value, str):
        return frozenset({value})
    return frozenset(value)


class DimensionSelection:
    """The resolved selection of one field on one comparison dimension."""

    __slots__ = ("dimension", "key", "selected", "source")

    def __init__(
        self,
        dimension: str,
        *,
        selected: bool,
        key: KeyStrategy | None,
        source: str,
    ) -> None:
        self.dimension = dimension
        self.selected = selected
        self.key = key
        self.source = source

    def as_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            "selected": self.selected,
            "key": self.key.name if self.key is not None else None,
            "source": self.source,
        }

    def __repr__(self) -> str:
        state = "selected" if self.selected else "excluded"
        key_name = self.key.name if self.key is not None else "identity"
        return f"<DimensionSelection {self.dimension}: {state} key={key_name}>"


class ContractEntry:
    """One selected field as listed for a comparison dimension."""

    __slots__ = (
        "canonical_name",
        "dimension",
        "inherited",
        "key",
        "key_name",
        "name",
        "origin",
        "origin_name",
        "source",
    )

    def __init__(
        self,
        dimension: str,
        name: str,
        canonical_name: str,
        origin: type | None,
        inherited: bool,
        key: KeyStrategy | None,
        source: str,
    ) -> None:
        self.dimension = dimension
        self.name = name
        self.canonical_name = canonical_name
        self.origin = origin
        self.origin_name = origin.__qualname__ if origin is not None else None
        self.inherited = inherited
        self.key = key
        self.key_name = key.name if key is not None else None
        self.source = source

    def as_dict(self) -> dict[str, Any]:
        return {
            "field": self.name,
            "canonical": self.canonical_name,
            "origin": self.origin_name,
            "inherited": self.inherited,
            "key": self.key_name,
            "key_declaration": dict(self.key.declaration)
            if self.key is not None
            else None,
            "source": self.source,
        }

    def __repr__(self) -> str:
        key_part = f" key={self.key_name!r}" if self.key is not None else ""
        origin_part = f" origin={self.origin_name}" if self.origin_name else ""
        return (
            f"<ContractEntry {self.dimension} {self.canonical_name!r}"
            f" (field={self.name!r}){origin_part}{key_part}>"
        )


class FieldContract:
    """The full contract view of a single attrs field across all dimensions."""

    __slots__ = (
        "attribute",
        "canonical_name",
        "excluded",
        "inherited",
        "name",
        "origin",
        "selections",
    )

    def __init__(
        self,
        attribute: Attribute,
        *,
        canonical_name: str,
        origin: type | None,
        inherited: bool,
        excluded: bool,
        selections: Mapping[str, DimensionSelection],
    ) -> None:
        self.attribute = attribute
        self.name = attribute.name
        self.canonical_name = canonical_name
        self.origin = origin
        self.inherited = inherited
        self.excluded = excluded
        self.selections = dict(selections)

    def selection(self, dimension: str) -> DimensionSelection:
        return self.selections[_validate_dimension(dimension)]

    def key_for(self, dimension: str) -> KeyStrategy | None:
        return self.selection(dimension).key

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "canonical": self.canonical_name,
            "origin": self.origin.__qualname__
            if self.origin is not None
            else None,
            "inherited": self.inherited,
            "excluded": self.excluded,
            "dimensions": {
                dimension: self.selections[dimension].as_dict()
                for dimension in DIMENSIONS
            },
        }

    def __repr__(self) -> str:
        return f"<FieldContract {self.name!r} -> {self.canonical_name!r}>"


class ValueContract:
    """Explicit projection of one attrs class onto eq/hash/order key tuples.

    Build one contract per object version. The contract is the authoritative
    statement of which fields feed each comparison dimension and which
    declared key strategy transforms each value. Use compare_contracts to
    judge whether two versions remain interchangeable dedup keys.
    """

    def __init__(
        self,
        cls: type | None = None,
        *,
        name: str | None = None,
        case_map: Callable[[str], str] | str | Mapping[str, str] | None = None,
        case_mapping: Any = None,
        field_map: Mapping[str, str] | None = None,
        name_map: Mapping[str, str] | None = None,
        exclude: Sequence[str] | frozenset[str] | set[str] = (),
        excluded: Sequence[str] = (),
        include: Sequence[str] | None = None,
        keys: Mapping[str, Any] | None = None,
        key_strategies: Mapping[str, Any] | None = None,
        eq_keys: Mapping[str, Any] | None = None,
        order_keys: Mapping[str, Any] | None = None,
    ) -> None:
        if cls is None:
            msg = "ValueContract requires an attrs class"
            raise ContractDefinitionError(msg)
        if not isinstance(cls, type) or not hasattr(cls, "__attrs_attrs__"):
            msg = f"{cls!r} is not an attrs class and cannot be projected"
            raise ContractDefinitionError(msg)

        self.cls: type = cls
        self.name: str = name or cls.__name__

        mapper_spec = case_map if case_map is not None else case_mapping
        self._case_mapper = _coerce_name_mapper(mapper_spec)
        rename_spec = field_map if field_map is not None else name_map
        self.field_map: Mapping[str, str] = MappingProxyType(
            dict(rename_spec) if rename_spec else {}
        )

        self.excluded_names: frozenset[str] = _as_name_set(
            exclude
        ) | _as_name_set(excluded)
        self.included_names: frozenset[str] | None = (
            _as_name_set(include) if include is not None else None
        )

        self._keys = _coerce_key_map(
            keys if keys is not None else key_strategies
        )
        self._eq_keys = _coerce_key_map(eq_keys)
        self._order_keys = _coerce_key_map(order_keys)

        self.fields: tuple[FieldContract, ...] = tuple(self._build_fields())
        self._canonical_index: dict[str, FieldContract] = {}
        for field_contract in self.fields:
            canonical = field_contract.canonical_name
            if canonical in self._canonical_index:
                previous = self._canonical_index[canonical]
                msg = (
                    f"Case/field mapping for contract {self.name!r} collapses "
                    f"fields {previous.name!r} and {field_contract.name!r} to "
                    f"the same canonical name {canonical!r}; cannot project "
                    "an unambiguous key."
                )
                raise ContractDefinitionError(msg)
            self._canonical_index[canonical] = field_contract

    # -- construction ----------------------------------------------------

    def _canonical_name(self, field_name: str) -> str:
        if field_name in self.field_map:
            return self.field_map[field_name]
        if self._case_mapper is not None:
            try:
                return self._case_mapper(field_name)
            except ContractDefinitionError:
                raise
            except Exception as exc:  # pragma: no cover - defensive
                msg = f"Case mapping failed for field {field_name!r}: {exc}"
                raise ContractDefinitionError(msg) from exc
        return field_name

    def _resolve_key(
        self, attribute: Attribute, dimension: str
    ) -> tuple[KeyStrategy | None, str]:
        name = attribute.name
        if dimension == ORDER:
            if name in self._order_keys:
                return self._order_keys[name], "contract.order_keys"
            if name in self._keys:
                return self._keys[name], "contract.keys"
            raw_key = (
                attribute.order_key
                if attribute.order_key is not None
                else attribute.eq_key
            )
            source = "attr.order_key"

        else:
            if name in self._eq_keys:
                return self._eq_keys[name], "contract.eq_keys"
            if name in self._keys:
                return self._keys[name], "contract.keys"
            raw_key = attribute.eq_key
            source = "attr.eq_key"

        if raw_key is None:
            return None, "identity"
        return coerce_key(raw_key, field=name, dimension=dimension), source

    def _build_fields(self) -> list[FieldContract]:
        result: list[FieldContract] = []
        for attribute in fields(self.cls):
            canonical = self._canonical_name(attribute.name)
            origin = _resolve_origin(self.cls, attribute.name)
            inherited = attribute.inherited
            excluded = attribute.name in self.excluded_names
            included = (
                self.included_names is None
                or attribute.name in self.included_names
            )
            active = included and not excluded

            eq_selected = active and bool(attribute.eq)
            hash_selected = active and (
                attribute.hash is True
                or (attribute.hash is None and bool(attribute.eq))
            )
            order_selected = active and bool(attribute.order)

            eq_key, eq_source = self._resolve_key(attribute, EQ)
            # Hash uses the same eq key strategy as the generated __hash__.
            hash_key, hash_source = eq_key, eq_source
            order_key, order_source = self._resolve_key(attribute, ORDER)

            selections = {
                EQ: DimensionSelection(
                    EQ, selected=eq_selected, key=eq_key, source=eq_source
                ),
                HASH: DimensionSelection(
                    HASH,
                    selected=hash_selected,
                    key=hash_key,
                    source=hash_source,
                ),
                ORDER: DimensionSelection(
                    ORDER,
                    selected=order_selected,
                    key=order_key,
                    source=order_source,
                ),
            }
            result.append(
                FieldContract(
                    attribute,
                    canonical_name=canonical,
                    origin=origin,
                    inherited=inherited,
                    excluded=excluded,
                    selections=selections,
                )
            )
        return result

    # -- listing / projection -------------------------------------------

    def entries(self, dimension: str) -> tuple[ContractEntry, ...]:
        """Return the selected field entries for dimension, in field order."""
        _validate_dimension(dimension)
        entries: list[ContractEntry] = []
        for field_contract in self.fields:
            selection = field_contract.selections[dimension]
            if not selection.selected:
                continue
            entries.append(
                ContractEntry(
                    dimension,
                    field_contract.name,
                    field_contract.canonical_name,
                    field_contract.origin,
                    field_contract.inherited,
                    selection.key,
                    selection.source,
                )
            )
        return tuple(entries)

    @property
    def eq(self) -> tuple[ContractEntry, ...]:
        """Selected entries for the eq dimension."""
        return self.entries(EQ)

    @property
    def hash(self) -> tuple[ContractEntry, ...]:
        """Selected entries for the hash dimension."""
        return self.entries(HASH)

    @property
    def order(self) -> tuple[ContractEntry, ...]:
        """Selected entries for the order dimension."""
        return self.entries(ORDER)

    def field_names(self, dimension: str) -> tuple[str, ...]:
        """Raw attribute names selected for dimension."""
        return tuple(entry.name for entry in self.entries(dimension))

    def canonical_names(self, dimension: str) -> tuple[str, ...]:
        """Canonical (mapping-normalized) names selected for dimension."""
        return tuple(entry.canonical_name for entry in self.entries(dimension))

    @staticmethod
    def _project_entry(entry: ContractEntry, instance: Any) -> Any:
        value = getattr(instance, entry.name)
        if entry.key is not None:
            value = entry.key(value)
        return value

    def project(self, instance: Any, dimension: str = EQ) -> tuple[Any, ...]:
        """Project instance onto the key tuple of dimension."""
        return tuple(
            self._project_entry(entry, instance)
            for entry in self.entries(dimension)
        )

    def eq_key(self, instance: Any) -> tuple[Any, ...]:
        """The equality/dedup key tuple (eq dimension)."""
        return self.project(instance, EQ)

    def hash_key(self, instance: Any) -> tuple[Any, ...]:
        """The hash-contract key tuple (hash dimension)."""
        return self.project(instance, HASH)

    def order_key(self, instance: Any) -> tuple[Any, ...]:
        """The ordering key tuple (order dimension)."""
        return self.project(instance, ORDER)

    def __call__(self, instance: Any) -> tuple[Any, ...]:
        return self.eq_key(instance)

    def describe(self) -> dict[str, Any]:
        """Return the explicit, JSON-serializable field/key listing."""
        return {
            "contract": self.name,
            "class": f"{self.cls.__module__}.{self.cls.__qualname__}",
            "case_map": getattr(
                self._case_mapper, "__name__", repr(self._case_mapper)
            ),
            "field_map": dict(self.field_map),
            "excluded": sorted(self.excluded_names),
            "dimensions": {
                dimension: [
                    entry.as_dict() for entry in self.entries(dimension)
                ]
                for dimension in DIMENSIONS
            },
            "fields": [
                field_contract.as_dict() for field_contract in self.fields
            ],
        }

    to_dict = describe

    def __repr__(self) -> str:
        counts = {
            dimension: len(self.entries(dimension)) for dimension in DIMENSIONS
        }
        return (
            f"<ValueContract {self.name!r} eq={counts[EQ]} "
            f"hash={counts[HASH]} order={counts[ORDER]}>"
        )


def value_contract(cls: type, **kwargs: Any) -> ValueContract:
    """Factory for ValueContract (alias of its constructor)."""
    return ValueContract(cls, **kwargs)


make_value_contract = value_contract
build_contract = value_contract

#: Short alias for the explicit value-contract projection.
Contract = ValueContract
#: Descriptive alias emphasizing the projection role.
ValueContractProjection = ValueContract


def project_value(
    contract: ValueContract, instance: Any, dimension: str = EQ
) -> tuple[Any, ...]:
    """Module-level projection helper."""
    return contract.project(instance, dimension)


project_contract = project_value


# ---------------------------------------------------------------------------
# Cross-version compatibility
# ---------------------------------------------------------------------------


class FieldMatch:
    """A reconciled field pair between two contracts for one dimension."""

    __slots__ = ("canonical_name", "left", "matched_by", "right", "side")

    def __init__(
        self,
        canonical_name: str,
        left: FieldContract | None,
        right: FieldContract | None,
        side: str,
        matched_by: str,
    ) -> None:
        self.canonical_name = canonical_name
        self.left = left
        self.right = right
        self.side = side  # "both" | "left_only" | "right_only"
        self.matched_by = matched_by  # "exact-name" | "canonical-map"

    def __repr__(self) -> str:
        return f"<FieldMatch {self.canonical_name!r} {self.side} via {self.matched_by}>"


class DimensionReport:
    """Compatibility result for a single comparison dimension."""

    __slots__ = ("conflicts", "dimension", "matches")

    def __init__(
        self,
        dimension: str,
        matches: Sequence[FieldMatch],
        conflicts: Sequence[ContractConflict],
    ) -> None:
        self.dimension = dimension
        self.matches: tuple[FieldMatch, ...] = tuple(matches)
        self.conflicts: tuple[ContractConflict, ...] = tuple(conflicts)

    @property
    def compatible(self) -> bool:
        return not self.conflicts

    ok = compatible

    def canonical_names(self) -> tuple[str, ...]:
        return tuple(match.canonical_name for match in self.matches)

    def as_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            "status": "compatible" if self.compatible else "conflict",
            "conflicts": [conflict.as_dict() for conflict in self.conflicts],
            "matches": [
                {
                    "canonical": match.canonical_name,
                    "side": match.side,
                    "matched_by": match.matched_by,
                    "left": match.left.name if match.left else None,
                    "right": match.right.name if match.right else None,
                }
                for match in self.matches
            ],
        }

    def __repr__(self) -> str:
        status = (
            "ok" if self.compatible else f"{len(self.conflicts)} conflict(s)"
        )
        return f"<DimensionReport {self.dimension}: {status}>"


class CompatibilityReport:
    """Result of comparing two ValueContract instances."""

    def __init__(
        self,
        left: ValueContract,
        right: ValueContract,
        dimension_reports: Sequence[DimensionReport],
    ) -> None:
        self.left = left
        self.right = right
        self._reports: dict[str, DimensionReport] = {
            report.dimension: report for report in dimension_reports
        }

    @property
    def dimensions(self) -> tuple[DimensionReport, ...]:
        return tuple(
            self._reports[dimension]
            for dimension in DIMENSIONS
            if dimension in self._reports
        )

    def report_for(self, dimension: str) -> DimensionReport | None:
        return self._reports.get(_validate_dimension(dimension))

    @property
    def conflicts(self) -> tuple[ContractConflict, ...]:
        return tuple(
            conflict
            for report in self.dimensions
            for conflict in report.conflicts
        )

    @property
    def compatible(self) -> bool:
        """True when every evaluated dimension is conflict-free."""
        return not self.conflicts

    ok = compatible

    def raise_if_conflicts(self) -> None:
        """Raise the first ContractConflict if any exist."""
        if self.conflicts:
            raise self.conflicts[0]

    def assert_compatible(self) -> CompatibilityReport:
        """Raise ContractConflictError aggregating all conflicts."""
        if self.conflicts:
            raise ContractConflictError(self.conflicts)
        return self

    def canonical_order(self, dimension: str) -> tuple[str, ...]:
        report = self.report_for(dimension)
        if report is None:
            return ()
        return report.canonical_names()

    def contract_for(self, instance: Any) -> ValueContract:
        """Select which side contract produced instance."""
        if isinstance(instance, self.left.cls):
            return self.left
        if isinstance(instance, self.right.cls):
            return self.right
        msg = (
            f"Instance {instance!r} is not an instance of either contracted "
            f"class {self.left.cls.__name__!r} or {self.right.cls.__name__!r}"
        )
        raise ContractDefinitionError(msg)

    def key_for(self, instance: Any, dimension: str = EQ) -> tuple[Any, ...]:
        """Project instance onto the report aligned canonical key.

        On a compatible report both sides select the same canonical fields in
        the same order, so the resulting tuple is a valid cross-version
        dedup/order key.
        """
        _validate_dimension(dimension)
        contract = self.contract_for(instance)
        entries = {
            entry.canonical_name: entry
            for entry in contract.entries(dimension)
        }
        key: list[Any] = []
        for canonical in self.canonical_order(dimension):
            entry = entries.get(canonical)
            if entry is None:
                continue
            key.append(ValueContract._project_entry(entry, instance))
        return tuple(key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "left": self.left.name,
            "right": self.right.name,
            "compatible": self.compatible,
            "conflicts": [conflict.as_dict() for conflict in self.conflicts],
            "dimensions": {
                dimension: self._reports[dimension].as_dict()
                for dimension in self._reports
            },
        }

    def __repr__(self) -> str:
        status = (
            "compatible"
            if self.compatible
            else f"{len(self.conflicts)} conflict(s)"
        )
        return f"<CompatibilityReport {self.left.name} ~ {self.right.name}: {status}>"


def strategies_compatible(
    left: KeyStrategy | None, right: KeyStrategy | None
) -> bool:
    """Whether two effective key strategies declare the same key semantics."""
    if left is None and right is None:
        return True
    if left is None or right is None:
        return False
    return left.is_compatible_with(right)


_CONTRACT_OPTIONS = {
    "name",
    "case_map",
    "case_mapping",
    "field_map",
    "name_map",
    "exclude",
    "excluded",
    "include",
    "keys",
    "key_strategies",
    "eq_keys",
    "order_keys",
}


def _as_contract(obj: Any, options: Mapping[str, Any]) -> ValueContract:
    if isinstance(obj, ValueContract):
        return obj
    if isinstance(obj, type) and hasattr(obj, "__attrs_attrs__"):
        construction_options = {
            key: value
            for key, value in options.items()
            if key in _CONTRACT_OPTIONS
        }
        return ValueContract(obj, **construction_options)
    msg = (
        "compare_contracts expects ValueContract instances or attrs classes, "
        f"got {type(obj).__name__!r}"
    )
    raise ContractDefinitionError(msg)


def _make_conflict(
    dimension: str,
    canonical: str,
    kind: str,
    message: str,
    left_field: FieldContract | None,
    right_field: FieldContract | None,
) -> ContractConflict:
    left_entry = None
    right_entry = None
    if left_field is not None:
        selection = left_field.selections[dimension]
        left_entry = ContractEntry(
            dimension,
            left_field.name,
            left_field.canonical_name,
            left_field.origin,
            left_field.inherited,
            selection.key,
            selection.source,
        )
    if right_field is not None:
        selection = right_field.selections[dimension]
        right_entry = ContractEntry(
            dimension,
            right_field.name,
            right_field.canonical_name,
            right_field.origin,
            right_field.inherited,
            selection.key,
            selection.source,
        )
    return ContractConflict(
        dimension,
        canonical,
        kind,
        message,
        left=left_entry,
        right=right_entry,
    )


def _compare_dimension(
    left: ValueContract, right: ValueContract, dimension: str
) -> DimensionReport:
    _validate_dimension(dimension)
    left_index = left._canonical_index
    right_index = right._canonical_index

    order: list[str] = []
    for field_contract in left.fields:
        canonical = field_contract.canonical_name
        if canonical not in order:
            order.append(canonical)
    for field_contract in right.fields:
        canonical = field_contract.canonical_name
        if canonical not in order:
            order.append(canonical)

    matches: list[FieldMatch] = []
    conflicts: list[ContractConflict] = []

    for canonical in order:
        left_field = left_index.get(canonical)
        right_field = right_index.get(canonical)
        left_selected = (
            left_field is not None
            and left_field.selections[dimension].selected
        )
        right_selected = (
            right_field is not None
            and right_field.selections[dimension].selected
        )

        if left_field is not None and right_field is not None:
            matched_by = (
                "exact-name"
                if left_field.name == right_field.name
                else "canonical-map"
            )
            matches.append(
                FieldMatch(
                    canonical, left_field, right_field, "both", matched_by
                )
            )
            left_label = left_field.name
            right_label = right_field.name
            if left_selected and not right_selected:
                conflicts.append(
                    _make_conflict(
                        dimension,
                        canonical,
                        "selection_mismatch",
                        f"[{dimension}] field {canonical!r} ({left_label!r} on "
                        f"{left.name}) is selected but {right_label!r} on "
                        f"{right.name} is not selected for this dimension "
                        "(excluded or comparison disabled).",
                        left_field,
                        right_field,
                    )
                )
            elif right_selected and not left_selected:
                conflicts.append(
                    _make_conflict(
                        dimension,
                        canonical,
                        "selection_mismatch",
                        f"[{dimension}] field {canonical!r} ({right_label!r} on "
                        f"{right.name}) is selected but {left_label!r} on "
                        f"{left.name} is not selected for this dimension "
                        "(excluded or comparison disabled).",
                        left_field,
                        right_field,
                    )
                )
            elif left_selected and right_selected:
                left_key = left_field.selections[dimension].key
                right_key = right_field.selections[dimension].key
                if not strategies_compatible(left_key, right_key):
                    left_key_name = (
                        left_key.name if left_key is not None else "identity"
                    )
                    right_key_name = (
                        right_key.name if right_key is not None else "identity"
                    )
                    conflicts.append(
                        _make_conflict(
                            dimension,
                            canonical,
                            "key_strategy_mismatch",
                            f"[{dimension}] field {canonical!r} uses incompatible "
                            f"key strategies across versions: {left.name}="
                            f"{left_key_name!r} vs {right.name}="
                            f"{right_key_name!r}; both must declare the same "
                            "compatible key semantics.",
                            left_field,
                            right_field,
                        )
                    )
        elif left_field is not None:
            matches.append(
                FieldMatch(
                    canonical, left_field, None, "left_only", "canonical"
                )
            )
            if left_selected:
                conflicts.append(
                    _make_conflict(
                        dimension,
                        canonical,
                        "missing_field",
                        f"[{dimension}] field {canonical!r} ({left_field.name!r} "
                        f"on {left.name}) is selected but no matching field "
                        f"exists on {right.name} after name mapping.",
                        left_field,
                        None,
                    )
                )
        elif right_field is not None:
            matches.append(
                FieldMatch(
                    canonical, None, right_field, "right_only", "canonical"
                )
            )
            if right_selected:
                conflicts.append(
                    _make_conflict(
                        dimension,
                        canonical,
                        "missing_field",
                        f"[{dimension}] field {canonical!r} ({right_field.name!r} "
                        f"on {right.name}) is selected but no matching field "
                        f"exists on {left.name} after name mapping.",
                        None,
                        right_field,
                    )
                )

    return DimensionReport(dimension, matches, conflicts)


def compare_contracts(
    left: ValueContract | type,
    right: ValueContract | type | None = None,
    *,
    dimensions: Sequence[str] = DIMENSIONS,
    **options: Any,
) -> CompatibilityReport:
    """Compare two contracts or attrs classes across the given dimensions.

    Pass ValueContract instances (with their own case/field maps) or attrs
    classes together with mapping/selection options (case_map, field_map,
    exclude, keys, ...). Returns a CompatibilityReport whose conflicts carry
    their dimension.
    """
    if right is None:
        msg = "compare_contracts() needs two contracts or attrs classes"
        raise ContractDefinitionError(msg)
    evaluated_dimensions = tuple(dimensions)
    for dimension in evaluated_dimensions:
        _validate_dimension(dimension)
    left_contract = _as_contract(left, options)
    right_contract = _as_contract(right, options)
    reports = [
        _compare_dimension(left_contract, right_contract, dimension)
        for dimension in evaluated_dimensions
    ]
    return CompatibilityReport(left_contract, right_contract, reports)


check_compatibility = compare_contracts
compare = compare_contracts


def assert_compatible(
    left: ValueContract | type,
    right: ValueContract | type,
    *,
    dimensions: Sequence[str] = DIMENSIONS,
    **options: Any,
) -> CompatibilityReport:
    """Compare and raise ContractConflictError on any conflict."""
    report = compare_contracts(left, right, dimensions=dimensions, **options)
    return report.assert_compatible()


ensure_compatible = assert_compatible
validate_contracts = assert_compatible


def contracts_compatible(
    left: ValueContract | type,
    right: ValueContract | type,
    *,
    dimensions: Sequence[str] = DIMENSIONS,
    **options: Any,
) -> bool:
    """Return whether the two contracts are compatible on dimensions."""
    return compare_contracts(
        left, right, dimensions=dimensions, **options
    ).compatible


def can_share_dedup_key(
    left: ValueContract | type,
    right: ValueContract | type,
    *,
    dimensions: Sequence[str] = DEDUP_DIMENSIONS,
    **options: Any,
) -> bool:
    """Whether two versions may be used as mutual queue deduplication keys.

    Dedup identity only depends on the eq and hash dimensions; the order
    dimension is irrelevant to set/dict membership.
    """
    return compare_contracts(
        left, right, dimensions=dimensions, **options
    ).compatible


def project_equal(
    left_contract: ValueContract,
    left_instance: Any,
    right_contract: ValueContract,
    right_instance: Any,
    dimension: str = EQ,
) -> bool:
    """First comparison capability: projected equality of two instances."""
    return left_contract.project(
        left_instance, dimension
    ) == right_contract.project(right_instance, dimension)


def project_compare(
    left_contract: ValueContract,
    left_instance: Any,
    right_contract: ValueContract,
    right_instance: Any,
    dimension: str = ORDER,
) -> int:
    """Second comparison capability: projected ordering (-1/0/1)."""
    left_key = left_contract.project(left_instance, dimension)
    right_key = right_contract.project(right_instance, dimension)
    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


class DedupKeyQueue:
    """A deduplication index driven by a value contract.

    Store projected key tuples in a dict so objects of different service
    versions that share a compatible contract collapse to one queue entry.
    """

    def __init__(
        self,
        contract: ValueContract | None = None,
        *,
        report: CompatibilityReport | None = None,
        dimension: str = EQ,
    ) -> None:
        if contract is None and report is None:
            msg = (
                "DedupKeyQueue requires a ValueContract or CompatibilityReport"
            )
            raise ContractDefinitionError(msg)
        _validate_dimension(dimension)
        self._contract = contract
        self._report = report
        self.dimension = dimension
        self._seen: dict[tuple[Any, ...], Any] = {}

    @classmethod
    def for_contract(
        cls, contract: ValueContract, dimension: str = EQ
    ) -> DedupKeyQueue:
        return cls(contract, dimension=dimension)

    @classmethod
    def for_report(
        cls, report: CompatibilityReport, dimension: str = EQ
    ) -> DedupKeyQueue:
        return cls(report=report, dimension=dimension)

    def key_for(self, instance: Any) -> tuple[Any, ...]:
        if self._report is not None:
            return self._report.key_for(instance, self.dimension)
        if self._contract is None:
            msg = "DedupKeyQueue has neither contract nor report"
            raise ContractDefinitionError(msg)
        return self._contract.project(instance, self.dimension)

    def add(self, instance: Any) -> bool:
        """Add instance; return True if it is a new dedup key."""
        key = self.key_for(instance)
        if key in self._seen:
            return False
        self._seen[key] = instance
        return True

    def add_all(self, instances: Sequence[Any]) -> int:
        """Add all instances; return the number of new keys."""
        return sum(self.add(instance) for instance in instances)

    def __contains__(self, instance: Any) -> bool:
        return self.key_for(instance) in self._seen

    def __len__(self) -> int:
        return len(self._seen)

    def keys(self) -> tuple[tuple[Any, ...], ...]:
        return tuple(self._seen)

    def first(self, key: tuple[Any, ...]) -> Any:
        return self._seen[key]


DedupQueue = DedupKeyQueue


__all__ = [
    "CASE_KEY_PRESETS",
    "DEDUP_DIMENSIONS",
    "DIMENSIONS",
    "EQ",
    "HASH",
    "ORDER",
    "CompatibilityError",
    "CompatibilityReport",
    "Contract",
    "ContractCompatibilityError",
    "ContractConflict",
    "ContractConflictError",
    "ContractDefinitionError",
    "ContractEntry",
    "ContractError",
    "DedupKeyQueue",
    "DedupQueue",
    "DimensionConflict",
    "DimensionReport",
    "FieldContract",
    "FieldMatch",
    "IncompatibleContractError",
    "KeyStrategy",
    "UndeclaredKeyError",
    "ValueContract",
    "ValueContractProjection",
    "assert_compatible",
    "build_contract",
    "can_share_dedup_key",
    "case_key",
    "casefold_key",
    "check_compatibility",
    "coerce_key",
    "compare",
    "compare_contracts",
    "declared_key",
    "ensure_compatible",
    "identity_key",
    "lower_key",
    "make_value_contract",
    "project_compare",
    "project_contract",
    "project_equal",
    "project_value",
    "strategies_compatible",
    "upper_key",
    "validate_contracts",
    "value_contract",
    "value_mapping_key",
]
