"""Schema-aware comparison of two API payloads.

The comparison is driven by a :class:`marshmallow.Schema`.  Values are loaded
once on each side, so ordinary Marshmallow hooks (and field ``pre_load`` /
``post_load`` callables) run exactly once per payload.  Raw input is walked
separately to retain the external field names, the location of the value in
each original payload, and whether the value came from the payload, a load
default, an explicit ``null``, or was missing altogether.
"""

from __future__ import annotations

import datetime as dt
import decimal
import inspect
import math
import typing
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from marshmallow import fields as ma_fields
from marshmallow.constants import missing
from marshmallow.utils import get_value

if typing.TYPE_CHECKING:
    from marshmallow.fields import Field
    from marshmallow.schema import Schema
    from marshmallow.types import StrSequenceOrSet


INPUT = "input"
MISSING = "missing"
DEFAULT = "default"
NULL = "null"


def _jsonable(value: typing.Any) -> typing.Any:  # noqa: PLR0911
    """Return a JSON-friendly representation of a value.

    Field serialization is preferred by the diff machinery.  This helper is
    only the last resort for values such as ``Raw`` fields or custom fields
    that do not have a JSON-native serialization.
    """
    if value is missing:
        return value
    if isinstance(value, decimal.Decimal):
        return format(value, "f")
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _join_path(parent: str, child: str) -> str:
    if not parent:
        return child
    if not child:
        return parent
    if child.startswith("["):
        return f"{parent}{child}"
    return f"{parent}.{child}"


def _format_key_part(name: str, value: typing.Any) -> str:
    if isinstance(value, str):
        rendered = repr(value)
    elif value is None:
        rendered = "null"
    else:
        rendered = str(value)
    return f"{name}={rendered}"


def _format_key(
    key_spec: typing.Any,
    key: typing.Any,
    display_names: Sequence[str] | None = None,
) -> str:
    if isinstance(key_spec, str):
        name = display_names[0] if display_names else key_spec
        return _format_key_part(name, key)
    if callable(key_spec):
        return repr(key)
    if isinstance(key_spec, Sequence) and not isinstance(key_spec, (str, bytes)):
        if isinstance(key, tuple) and len(key) == len(key_spec):
            return ",".join(
                _format_key_part(
                    display_names[index] if display_names else str(name), value
                )
                for index, (name, value) in enumerate(zip(key_spec, key, strict=True))
            )
    return repr(key)


def _freeze_key(value: typing.Any) -> typing.Any:
    """Make list/dict business keys usable as dictionary keys."""
    if isinstance(value, Mapping):
        return tuple(sorted((key, _freeze_key(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_key(item) for item in value)
    return value


@dataclass(frozen=True)
class DiffSide:
    """One side of a reported difference."""

    path: str
    source: str
    value: typing.Any = missing
    converted: typing.Any = missing
    raw: typing.Any = missing
    index: int | None = None

    def to_dict(self, *, include_converted: bool = False) -> dict[str, typing.Any]:
        data: dict[str, typing.Any] = {"path": self.path, "source": self.source}
        if self.source != MISSING:
            data["value"] = _jsonable(self.value)
        if include_converted and self.converted is not missing:
            data["converted"] = _jsonable(self.converted)
        if self.raw is not missing:
            data["raw"] = _jsonable(self.raw)
        if self.index is not None:
            data["index"] = self.index
        return data


@dataclass(frozen=True)
class Difference:
    """A field or keyed list-item difference."""

    path: str
    left: DiffSide
    right: DiffSide
    field: str | None = None
    kind: str = "changed"
    match: typing.Any = missing
    match_field: str | None = None

    def to_dict(self, *, include_converted: bool = False) -> dict[str, typing.Any]:
        data: dict[str, typing.Any] = {
            "path": self.path,
            "kind": self.kind,
            "left": self.left.to_dict(include_converted=include_converted),
            "right": self.right.to_dict(include_converted=include_converted),
            "left_path": self.left.path,
            "right_path": self.right.path,
            "left_source": self.left.source,
            "right_source": self.right.source,
        }
        if self.field is not None:
            data["field"] = self.field
        if self.match is not missing:
            data["match"] = _jsonable(self.match)
        if self.match_field is not None:
            data["match_field"] = self.match_field
        return data


class DiffReport(dict):
    """Mapping returned by :func:`diff`.

    The mapping has the keys ``equal`` and ``differences``.  The latter is a
    list of JSON-friendly dictionaries.  Rich :class:`Difference` objects are
    available from :attr:`entries`.
    """

    def __init__(self, entries: list[Difference], *, include_converted: bool = False):
        self.entries = entries
        self.include_converted = include_converted
        super().__init__(
            equal=not entries,
            differences=[
                entry.to_dict(include_converted=include_converted) for entry in entries
            ],
        )

    @property
    def equal(self) -> bool:
        return typing.cast("bool", self["equal"])

    @property
    def differences(self) -> list[dict[str, typing.Any]]:
        return typing.cast("list[dict[str, typing.Any]]", self["differences"])

    @property
    def changes(self) -> list[dict[str, typing.Any]]:
        """Alias for :attr:`differences`."""
        return self.differences

    def __getitem__(self, key: str) -> typing.Any:
        if key in {"changes", "changed"}:
            key = "differences"
        return super().__getitem__(key)

    def get(self, key: str, default: typing.Any = None) -> typing.Any:
        if key in {"changes", "changed"}:
            key = "differences"
        return super().get(key, default)

    def __bool__(self) -> bool:
        return bool(self.entries)

    def to_dict(
        self, *, include_converted: bool | None = None
    ) -> dict[str, typing.Any]:
        if include_converted is None:
            include_converted = self.include_converted
        return {
            "equal": not self.entries,
            "differences": [
                entry.to_dict(include_converted=include_converted)
                for entry in self.entries
            ],
        }

    def to_json(self, **kwargs) -> str:
        import json  # noqa: PLC0415

        return json.dumps(self.to_dict(), **kwargs)


@dataclass
class _ListItem:
    key: typing.Any
    raw_index: int
    raw: typing.Any
    loaded_index: int
    loaded: typing.Any


def _field_name(field: Field | None, name: str) -> str:
    if field is None:
        return name
    return field.data_key if field.data_key is not None else name


def _field_internal_name(field: Field | None, name: str) -> str:
    if field is None:
        return name
    return field.attribute or name


def _nested_schema(field: Field | None) -> Schema | None:
    if isinstance(field, ma_fields.Pluck):
        return None
    if isinstance(field, ma_fields.Nested):
        return field.schema
    if isinstance(field, ma_fields.List) and isinstance(field.inner, ma_fields.Nested):
        return field.inner.schema
    return None


def _is_keyed_collection(field: Field | None) -> bool:
    if isinstance(field, ma_fields.Pluck):
        return False
    if isinstance(field, ma_fields.List):
        return _nested_schema(field) is not None
    if isinstance(field, ma_fields.Nested):
        schema = field.schema
        return bool(field.many if field.many is not None else schema.many)
    return False


def _lookup_raw(
    data: typing.Any, field: Field | None, name: str
) -> tuple[bool, typing.Any, str]:
    if not isinstance(data, Mapping):
        return False, missing, _field_name(field, name)
    candidates: list[str] = []
    for candidate in (
        _field_name(field, name),
        name,
        _field_internal_name(field, name),
    ):
        if candidate not in candidates:
            candidates.append(candidate)
    for candidate in candidates:
        if candidate in data:
            return True, data[candidate], candidate
    return False, missing, _field_name(field, name)


def _normalize_aliases(schema: Schema, value: typing.Any) -> typing.Any:
    """Rename internal field names to the schema's external names for loading.

    Both collectors may use either the Python attribute name or the API
    ``data_key``.  Only the copy handed to ``Schema.load`` is normalized; the
    original payload is retained for provenance and path reporting.
    """
    if not isinstance(value, Mapping):
        return value
    result = dict(value)
    for name, field in schema.load_fields.items():
        external = _field_name(field, name)
        source_key = None
        for candidate in (external, name):
            if candidate in value:
                source_key = candidate
                break
        if source_key is None:
            continue
        field_value = value[source_key]
        if source_key != external and external not in result:
            result.pop(source_key, None)
            result[external] = field_value
        result[external] = _normalize_field_aliases(field, field_value)
    return result


def _normalize_field_aliases(field: Field | None, value: typing.Any) -> typing.Any:
    if value is None or field is None:
        return value
    if isinstance(field, ma_fields.List):
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            return [_normalize_field_aliases(field.inner, item) for item in value]
        return value
    schema = _nested_schema(field)
    if schema is not None:
        many = False
        if isinstance(field, ma_fields.List):
            many = True
        elif isinstance(field, ma_fields.Nested):
            many = bool(field.many if field.many is not None else schema.many)
        if many and isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            return [_normalize_aliases(schema, item) for item in value]
        return _normalize_aliases(schema, value)
    return value


def _partial_for_missing_required(
    schema: Schema, raw: typing.Any, prefix: str = ""
) -> list[str]:
    """Build the smallest partial list that lets us report missing required fields.

    Non-required missing fields are deliberately left alone so Marshmallow
    applies ``load_default`` normally (including callable defaults).
    """
    if not isinstance(raw, Mapping):
        return []
    paths: list[str] = []
    for name, field in schema.load_fields.items():
        present, value, _ = _lookup_raw(raw, field, name)
        child_prefix = f"{prefix}{name}."
        if not present:
            if field.required:
                paths.append(f"{prefix}{name}")
            continue
        nested = _nested_schema(field)
        if nested is None or value is None:
            continue
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            for item in value:
                for path in _partial_for_missing_required(nested, item, child_prefix):
                    if path not in paths:
                        paths.append(path)
        else:
            for path in _partial_for_missing_required(nested, value, child_prefix):
                if path not in paths:
                    paths.append(path)
    return paths


def _values_equal(left: typing.Any, right: typing.Any) -> bool:
    if left is missing or right is missing:
        return left is right
    if isinstance(left, float) and isinstance(right, float):
        if math.isnan(left) and math.isnan(right):
            return True
    if isinstance(left, decimal.Decimal) and isinstance(right, decimal.Decimal):
        if left.is_nan() and right.is_nan():
            return True
    try:
        return bool(left == right)
    except Exception:  # noqa: BLE001
        return False


def _render_field(  # noqa: PLR0911
    field: Field | None,
    value: typing.Any,
    name: str,
    parent: typing.Any = None,
) -> typing.Any:
    if value is missing or value is None:
        return value
    if field is None:
        return _jsonable(value)
    try:
        if isinstance(field, ma_fields.Pluck):
            child_name = field.field_name
            child = field.schema.fields[child_name]
            child_value = get_value(
                value, _field_internal_name(child, child_name), missing
            )
            return _render_field(child, child_value, child_name, value)
        if isinstance(field, ma_fields.List):
            if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
                return [
                    _render_field(field.inner, item, name, parent) for item in value
                ]
        if isinstance(field, ma_fields.Tuple):
            if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
                return [
                    _render_field(child, item, name, parent)
                    for child, item in zip(field.tuple_fields, value, strict=False)
                ]
        schema = _nested_schema(field)
        if schema is not None:
            many = False
            if isinstance(field, ma_fields.List):
                many = True
            elif isinstance(field, ma_fields.Nested):
                many = bool(field.many if field.many is not None else schema.many)
            if (
                many
                and isinstance(value, Sequence)
                and not isinstance(value, (str, bytes))
            ):
                return [_render_mapping(schema, item) for item in value]
            return _render_mapping(schema, value)
        return _jsonable(field._serialize(value, name, parent))  # noqa: SLF001
    except Exception:  # noqa: BLE001
        return _jsonable(value)


def _render_mapping(schema: Schema, value: typing.Any) -> typing.Any:
    if value is None or value is missing:
        return value
    result: dict[str, typing.Any] = {}
    for name, field in schema.dump_fields.items():
        field_value = get_value(value, _field_internal_name(field, name), missing)
        if field_value is missing:
            continue
        result[_field_name(field, name)] = _render_field(
            field, field_value, name, value
        )
    return result


def _source(field: Field | None, *, present: bool, raw: typing.Any) -> str:
    if not present:
        if field is not None and field.load_default is not missing:
            return DEFAULT
        return MISSING
    if raw is None:
        return NULL
    return INPUT


class _Comparer:
    def __init__(
        self,
        left_schema: Schema,
        right_schema: Schema,
        *,
        list_keys: typing.Any,
    ):
        self.left_schema = left_schema
        self.right_schema = right_schema
        self.list_keys = list_keys
        self.entries: list[Difference] = []

    def compare(
        self,
        left_raw: typing.Any,
        right_raw: typing.Any,
        left_loaded: typing.Any,
        right_loaded: typing.Any,
        *,
        left_schema: Schema | None = None,
        right_schema: Schema | None = None,
        path: str = "",
        left_path: str = "",
        right_path: str = "",
        external_path: str = "",
        internal_path: str = "",
    ) -> None:
        left_schema = left_schema or self.left_schema
        right_schema = right_schema or self.right_schema
        left_fields = left_schema.load_fields
        right_fields = right_schema.load_fields
        names = list(left_fields)
        names.extend(name for name in right_fields if name not in left_fields)
        for name in names:
            left_field = left_fields.get(name)
            right_field = right_fields.get(name)
            self._compare_field(
                name,
                left_field,
                right_field,
                left_raw,
                right_raw,
                left_loaded,
                right_loaded,
                path=path,
                left_path=left_path,
                right_path=right_path,
                external_path=external_path,
                internal_path=internal_path,
            )

    def _compare_field(
        self,
        name: str,
        left_field: Field | None,
        right_field: Field | None,
        left_raw_parent: typing.Any,
        right_raw_parent: typing.Any,
        left_loaded_parent: typing.Any,
        right_loaded_parent: typing.Any,
        *,
        path: str,
        left_path: str,
        right_path: str,
        external_path: str,
        internal_path: str,
    ) -> None:
        left_present, left_raw, left_key = _lookup_raw(
            left_raw_parent, left_field, name
        )
        right_present, right_raw, right_key = _lookup_raw(
            right_raw_parent, right_field, name
        )
        left_source = _source(left_field, present=left_present, raw=left_raw)
        right_source = _source(right_field, present=right_present, raw=right_raw)
        left_value = (
            get_value(
                left_loaded_parent,
                _field_internal_name(left_field, name),
                missing,
            )
            if left_loaded_parent is not missing and left_loaded_parent is not None
            else missing
        )
        right_value = (
            get_value(
                right_loaded_parent,
                _field_internal_name(right_field, name),
                missing,
            )
            if right_loaded_parent is not missing and right_loaded_parent is not None
            else missing
        )
        if left_source == DEFAULT and left_value is missing:
            left_source = MISSING
        if right_source == DEFAULT and right_value is missing:
            right_source = MISSING

        canonical_name = _field_name(left_field or right_field, name)
        field_path = _join_path(path, canonical_name)
        left_field_path = _join_path(left_path, left_key)
        right_field_path = _join_path(right_path, right_key)
        child_external_path = _join_path(
            external_path, _field_name(left_field or right_field, name)
        )
        child_internal_path = _join_path(internal_path, name)

        left_nested = _nested_schema(left_field)
        right_nested = _nested_schema(right_field)

        if (
            left_source == INPUT
            and right_source == INPUT
            and left_nested is not None
            and right_nested is not None
            and isinstance(left_raw, Mapping)
            and isinstance(right_raw, Mapping)
            and not _is_keyed_collection(left_field)
            and not _is_keyed_collection(right_field)
        ):
            self.compare(
                left_raw,
                right_raw,
                left_value,
                right_value,
                left_schema=left_nested,
                right_schema=right_nested,
                path=field_path,
                left_path=left_field_path,
                right_path=right_field_path,
                external_path=child_external_path,
                internal_path=child_internal_path,
            )
            return

        if (
            left_source == INPUT
            and right_source == INPUT
            and _is_keyed_collection(left_field)
            and _is_keyed_collection(right_field)
            and isinstance(left_raw, Sequence)
            and not isinstance(left_raw, (str, bytes))
            and isinstance(right_raw, Sequence)
            and not isinstance(right_raw, (str, bytes))
        ):
            self._compare_keyed_collection(
                name,
                left_field,
                right_field,
                left_raw,
                right_raw,
                left_value,
                right_value,
                path=field_path,
                left_path=left_field_path,
                right_path=right_field_path,
                external_path=child_external_path,
                internal_path=child_internal_path,
            )
            return

        self._emit(
            field_path,
            left_field_path,
            right_field_path,
            left_field,
            right_field,
            name,
            left_source,
            right_source,
            left_raw,
            right_raw,
            left_value,
            right_value,
            left_loaded_parent,
            right_loaded_parent,
            canonical_name,
        )

    def _emit(
        self,
        field_path: str,
        left_path: str,
        right_path: str,
        left_field: Field | None,
        right_field: Field | None,
        name: str,
        left_source: str,
        right_source: str,
        left_raw: typing.Any,
        right_raw: typing.Any,
        left_value: typing.Any,
        right_value: typing.Any,
        left_loaded_parent: typing.Any,
        right_loaded_parent: typing.Any,
        field_name: str,
        *,
        match: typing.Any = missing,
        match_field: str | None = None,
    ) -> None:
        if left_source == right_source and _values_equal(left_value, right_value):
            return
        if left_source == MISSING and right_source == MISSING:
            return
        if MISSING in {left_source, right_source}:
            kind = "missing"
        elif left_source != right_source:
            kind = "source"
        else:
            kind = "changed"
        left_rendered = (
            _render_field(left_field, left_value, name, left_loaded_parent)
            if left_source != MISSING
            else missing
        )
        right_rendered = (
            _render_field(right_field, right_value, name, right_loaded_parent)
            if right_source != MISSING
            else missing
        )
        self.entries.append(
            Difference(
                path=field_path,
                field=field_name,
                kind=kind,
                left=DiffSide(
                    path=left_path,
                    source=left_source,
                    value=left_rendered,
                    converted=left_value,
                    raw=left_raw,
                ),
                right=DiffSide(
                    path=right_path,
                    source=right_source,
                    value=right_rendered,
                    converted=right_value,
                    raw=right_raw,
                ),
                match=match,
                match_field=match_field,
            )
        )

    def _resolve_list_key(
        self,
        *,
        path: str,
        external_path: str,
        internal_path: str,
        field_name: str,
    ) -> typing.Any:
        specs = self.list_keys
        if specs is None:
            return None
        if not isinstance(specs, Mapping):
            return specs
        if not path and "$" in specs:
            return specs["$"]
        candidates = [
            path,
            external_path,
            internal_path,
            field_name,
            external_path.replace("[*]", ""),
            internal_path.replace("[*]", ""),
        ]
        for candidate in candidates:
            if candidate and candidate in specs:
                return specs[candidate]
        return None

    def _key_fields(
        self, schema: Schema, key_spec: typing.Any
    ) -> list[tuple[str, Field | None]]:
        if callable(key_spec):
            return []
        names = [key_spec] if isinstance(key_spec, str) else list(key_spec)
        result: list[tuple[str, Field | None]] = []
        for name in names:
            field = None
            for field_name, candidate in schema.fields.items():
                if name in {field_name, candidate.data_key, candidate.attribute}:
                    field = candidate
                    break
            result.append((name, field))
        return result

    def _key_display_names(
        self, schema: Schema, key_spec: typing.Any
    ) -> list[str] | None:
        if callable(key_spec):
            return None
        return [
            _field_name(field, name)
            for name, field in self._key_fields(schema, key_spec)
        ]

    def _item_key(
        self,
        schema: Schema,
        key_spec: typing.Any,
        loaded: typing.Any,
        raw: typing.Any,
    ) -> typing.Any:
        if callable(key_spec):
            try:
                parameter_count = len(inspect.signature(key_spec).parameters)
            except (TypeError, ValueError):
                parameter_count = 1
            if parameter_count > 1:
                return key_spec(loaded, raw)
            return key_spec(loaded)
        values: list[typing.Any] = []
        for name, field in self._key_fields(schema, key_spec):
            value = (
                get_value(loaded, _field_internal_name(field, name), missing)
                if loaded is not None
                else missing
            )
            if value is missing:
                present, value, _ = _lookup_raw(raw, field, name)
                if not present:
                    raise ValueError(
                        f"Cannot align nested list item: business key {name!r} "
                        "is not present"
                    )
            values.append(value)
        if isinstance(key_spec, str):
            return _freeze_key(values[0])
        return _freeze_key(tuple(values))

    def _index_items(
        self,
        schema: Schema,
        key_spec: typing.Any,
        raw_items: Sequence,
        loaded_items: typing.Any,
    ) -> list[_ListItem]:
        items: list[_ListItem] = []
        loaded_sequence = (
            loaded_items
            if isinstance(loaded_items, Sequence)
            and not isinstance(loaded_items, (str, bytes))
            else []
        )
        for index, raw_item in enumerate(raw_items):
            loaded = loaded_sequence[index] if index < len(loaded_sequence) else missing
            items.append(
                _ListItem(
                    key=self._item_key(schema, key_spec, loaded, raw_item),
                    raw_index=index,
                    raw=raw_item,
                    loaded_index=index,
                    loaded=loaded,
                )
            )
        return items

    def _compare_keyed_collection(
        self,
        name: str,
        left_field: Field,
        right_field: Field,
        left_raw: Sequence,
        right_raw: Sequence,
        left_loaded: typing.Any,
        right_loaded: typing.Any,
        *,
        path: str,
        left_path: str,
        right_path: str,
        external_path: str,
        internal_path: str,
    ) -> None:
        key_spec = self._resolve_list_key(
            path=path,
            external_path=external_path,
            internal_path=internal_path,
            field_name=name,
        )
        if key_spec is None:
            raise ValueError(
                "Nested lists must be aligned by a caller-selected business key. "
                f"Pass list_keys={{{path or name!r}: '<key field>'}} to diff()."
            )
        left_schema = _nested_schema(left_field)
        right_schema = _nested_schema(right_field)
        if left_schema is None or right_schema is None:  # pragma: no cover - guarded
            return
        display_names = self._key_display_names(left_schema, key_spec)
        left_items = self._index_items(left_schema, key_spec, left_raw, left_loaded)
        right_items = self._index_items(right_schema, key_spec, right_raw, right_loaded)
        left_by_key: dict[typing.Any, _ListItem] = {}
        for item in left_items:
            if item.key in left_by_key:
                raise ValueError(
                    f"Duplicate business key {item.key!r} in {path or name!r} on the left"
                )
            left_by_key[item.key] = item
        right_by_key: dict[typing.Any, _ListItem] = {}
        for item in right_items:
            if item.key in right_by_key:
                raise ValueError(
                    f"Duplicate business key {item.key!r} in {path or name!r} on the right"
                )
            right_by_key[item.key] = item

        for left_item in left_items:
            key_text = _format_key(key_spec, left_item.key, display_names)
            item_path = f"{path}[{key_text}]" if path else f"[{key_text}]"
            left_item_path = f"{left_path}[{left_item.raw_index}]"
            right_item = right_by_key.get(left_item.key)
            if right_item is None:
                right_item_path = f"{right_path}[{key_text}]"
                self.entries.append(
                    Difference(
                        path=item_path,
                        kind="missing",
                        left=DiffSide(
                            path=left_item_path,
                            source=INPUT,
                            value=_render_mapping(left_schema, left_item.loaded),
                            converted=left_item.loaded,
                            raw=left_item.raw,
                            index=left_item.raw_index,
                        ),
                        right=DiffSide(path=right_item_path, source=MISSING),
                        match=_jsonable(left_item.key),
                        match_field=key_spec if isinstance(key_spec, str) else None,
                    )
                )
                continue
            right_item_path = f"{right_path}[{right_item.raw_index}]"
            self.compare(
                left_item.raw,
                right_item.raw,
                left_item.loaded,
                right_item.loaded,
                left_schema=left_schema,
                right_schema=right_schema,
                path=item_path,
                left_path=left_item_path,
                right_path=right_item_path,
                external_path=external_path,
                internal_path=internal_path,
            )

        for right_item in right_items:
            if right_item.key in left_by_key:
                continue
            key_text = _format_key(key_spec, right_item.key, display_names)
            item_path = f"{path}[{key_text}]" if path else f"[{key_text}]"
            left_item_path = f"{left_path}[{key_text}]"
            right_item_path = f"{right_path}[{right_item.raw_index}]"
            self.entries.append(
                Difference(
                    path=item_path,
                    kind="missing",
                    left=DiffSide(path=left_item_path, source=MISSING),
                    right=DiffSide(
                        path=right_item_path,
                        source=INPUT,
                        value=_render_mapping(right_schema, right_item.loaded),
                        converted=right_item.loaded,
                        raw=right_item.raw,
                        index=right_item.raw_index,
                    ),
                    match=_jsonable(right_item.key),
                    match_field=key_spec if isinstance(key_spec, str) else None,
                )
            )


def _normalize_list_keys(list_keys: typing.Any) -> typing.Any:
    if list_keys is None or isinstance(list_keys, Mapping):
        return list_keys
    if isinstance(list_keys, str) or callable(list_keys):
        return list_keys
    if isinstance(list_keys, Sequence):
        return dict(list_keys)
    raise TypeError(
        "list_keys must be a mapping, a key field name, a callable, or pairs"
    )


def diff(
    schema: Schema,
    left: typing.Any,
    right: typing.Any,
    *,
    many: bool | None = None,
    partial: bool | StrSequenceOrSet | None = None,
    unknown: typing.Any = None,
    list_keys: typing.Any = None,
    list_key: typing.Any = None,
    business_keys: typing.Any = None,
    left_schema: Schema | None = None,
    right_schema: Schema | None = None,
    include_converted: bool = False,
) -> DiffReport:
    """Return the API-facing differences between two payloads.

    :param schema: Schema used to convert and describe both payloads.
    :param left: Original payload from the left collector.
    :param right: Original payload from the right collector.
    :param many: Whether the payloads are collections. Defaults to ``schema.many``.
    :param partial: Partial-loading configuration. By default, only missing
        required fields are made partial so that the diff can report them.
    :param unknown: Passed to `Schema.load`. Defaults to the schema option.
    :param list_keys: Business key used to align nested lists. Either a mapping
        from field path (for example ``{"measurements": "sample_id"}``), a
        single key field name applied to every nested list, a sequence of
        ``(path, key)`` pairs, or a callable receiving a loaded list item.
    :param list_key: Alias for ``list_keys`` when one key applies to every list.
    :param business_keys: Alias for ``list_keys``.
    :param left_schema: Optional schema for the left payload.
    :param right_schema: Optional schema for the right payload.
    :param include_converted: Include converted Python values in the report.
    """
    if list_keys is not None and (list_key is not None or business_keys is not None):
        raise TypeError("Pass only one of list_keys, list_key, or business_keys")
    list_keys = list_keys or list_key or business_keys
    left_schema = left_schema or schema
    right_schema = right_schema or schema
    many = left_schema.many if many is None else bool(many)
    normalized_list_keys = _normalize_list_keys(list_keys)

    def load(side_schema: Schema, raw: typing.Any) -> typing.Any:
        normalized = (
            [_normalize_aliases(side_schema, item) for item in raw]
            if many
            else _normalize_aliases(side_schema, raw)
        )
        if partial is not None:
            partial_value: typing.Any = partial
        elif many:
            partial_value = []
            for item in normalized:
                for path in _partial_for_missing_required(side_schema, item):
                    if path not in partial_value:
                        partial_value.append(path)
        else:
            partial_value = _partial_for_missing_required(side_schema, normalized)
        if not partial_value:
            partial_value = None
        return side_schema.load(
            normalized,
            many=many,
            partial=partial_value,
            unknown=unknown,
        )

    left_loaded = load(left_schema, left)
    right_loaded = load(right_schema, right)
    comparer = _Comparer(left_schema, right_schema, list_keys=normalized_list_keys)

    if many:
        key_spec = (
            normalized_list_keys.get("$")
            if isinstance(normalized_list_keys, Mapping)
            else normalized_list_keys
        )
        if key_spec is None:
            raise ValueError(
                "many=True requires a top-level business key to align rows. "
                "Pass list_keys={'$': '<row key field>'}."
            )
        comparer._compare_keyed_collection(  # noqa: SLF001
            "",
            ma_fields.Nested(lambda: left_schema, many=True),
            ma_fields.Nested(lambda: right_schema, many=True),
            left,
            right,
            left_loaded,
            right_loaded,
            path="",
            left_path="",
            right_path="",
            external_path="",
            internal_path="",
        )
    else:
        comparer.compare(left, right, left_loaded, right_loaded)
    return DiffReport(comparer.entries, include_converted=include_converted)


diff_schema = diff


__all__ = [
    "DEFAULT",
    "INPUT",
    "MISSING",
    "NULL",
    "DiffReport",
    "DiffSide",
    "Difference",
    "diff",
    "diff_schema",
]
