"""Optional PATCH-style partial loading.

Unlike :meth:`Schema.load(partial=True) <marshmallow.Schema.load>`, which only
relaxes required-field checks, this module keeps the three PATCH intents apart:

* a key present in the payload with a value means *set/modify* (``"set"``);
* an explicit empty value means *clear* (``"clear"``);
* :data:`RESET` means *restore the field's ``load_default``* (``"reset"``);
* :data:`DELETE` means *remove the key* (``"delete"``);
* a key absent from the payload means *no operation*, and the existing value is
  left untouched -- no default is ever backfilled for missing keys.

Every value that is actually provided still goes through the field's own
deserialization (custom conversions and field validators). The schema-level
``validates_schema`` cross-field checks run afterwards on the merged result.
"""

from __future__ import annotations

import copy
import typing
from dataclasses import dataclass, field

from marshmallow import RAISE
from marshmallow.constants import missing
from marshmallow.decorators import POST_LOAD, PRE_LOAD, VALIDATES_SCHEMA
from marshmallow.error_store import ErrorStore
from marshmallow.exceptions import ValidationError
from marshmallow.fields import Field, List, Nested
from marshmallow.schema import Schema
from marshmallow.utils import is_sequence_but_not_string


class _PatchSentinel:
    """Marker carrying an explicit PATCH intent that plain values cannot express."""

    __slots__ = ("name",)

    def __init__(self, name: str):
        self.name = name

    def __repr__(self) -> str:
        return f"<marshmallow.patch.{self.name}>"


#: Restore the target field's ``load_default`` (the recommended default).
RESET = _PatchSentinel("RESET")
#: Remove the target key (or nested row) from the current state.
DELETE = _PatchSentinel("DELETE")

SET = "set"
CLEAR = "clear"
RESET_OP = "reset"
DELETE_OP = "delete"

#: Operations recorded for a successful patch, in payload order.
FieldOperation = dict[str, typing.Any]


@dataclass(frozen=True)
class PatchResult:
    """Outcome of a successful partial load.

    :param data: The new state after applying the patch to the current state.
    :param operations: The field operations that were applied, in payload order.
    """

    data: dict[str, typing.Any]
    operations: list[FieldOperation] = field(default_factory=list)


class _PatchLoader:
    """Apply one PATCH payload to one state while collecting every error."""

    def __init__(
        self,
        schema: Schema,
        *,
        unknown: str | None,
        row_keys: typing.Mapping[str, str] | None = None,
    ):
        self.schema = schema
        self.unknown = schema.unknown if unknown is None else unknown
        self.row_keys = dict(row_keys or {})
        self.error_store = ErrorStore()
        self.operations: list[FieldOperation] = []

    def _child_loader(self, schema: Schema, unknown: str | None) -> "_PatchLoader":
        child = _PatchLoader(schema, unknown=unknown, row_keys=self.row_keys)
        child.error_store = self.error_store
        child.operations = self.operations
        return child

    def _store_error(
        self,
        messages: typing.Any,
        path: tuple[str, ...],
    ) -> None:
        """Store messages under a nested path, using ints for list indices."""
        if not path:
            self.error_store.store_error(messages)
            return
        wrapped = _nest_messages(path, messages)
        head = next(iter(wrapped))
        self.error_store.store_error(wrapped[head], head)

    def _apply_object(
        self,
        schema: Schema,
        state: dict[str, typing.Any],
        patch: typing.Mapping[str, typing.Any],
        *,
        path: tuple[str, ...],
        error_path: tuple[str, ...] | None = None,
        skip_fields: typing.Container[str] = (),
    ) -> None:
        error_path = path if error_path is None else error_path
        known_data_keys = {
            field_obj.data_key if field_obj.data_key is not None else attr_name
            for attr_name, field_obj in schema.load_fields.items()
        }
        for data_key in patch:
            if data_key not in known_data_keys and self.unknown == RAISE:
                self._store_error(
                    [schema.error_messages["unknown"]], (*error_path, data_key)
                )
        for attr_name, field_obj in schema.load_fields.items():
            data_key = field_obj.data_key if field_obj.data_key is not None else attr_name
            if data_key not in patch:
                # Missing key: no operation. Never backfill load_default.
                continue
            key = field_obj.attribute or attr_name
            field_path = (*path, data_key)
            field_error_path = (*error_path, data_key)
            if data_key in skip_fields:
                continue
            self._apply_field(
                field_obj,
                key,
                state,
                patch[data_key],
                field_path,
                field_error_path,
            )

    def _apply_field(
        self,
        field_obj: Field,
        key: str,
        state: dict[str, typing.Any],
        raw_value: typing.Any,
        path: tuple[str, ...],
        error_path: tuple[str, ...],
    ) -> None:
        if raw_value is DELETE:
            state.pop(key, None)
            self._record(path, DELETE_OP, None)
            return
        if raw_value is RESET:
            if field_obj.load_default is missing:
                self._store_error(
                    ["Cannot reset field without a load_default."], error_path
                )
                return
            default_value = field_obj.load_default
            state[key] = default_value() if callable(default_value) else default_value
            self._record(path, RESET_OP, state[key])
            return
        if isinstance(field_obj, Nested) and not field_obj.schema.many:
            if not isinstance(raw_value, typing.Mapping):
                self._deserialize_scalar(
                    field_obj, key, state, raw_value, path, error_path
                )
                return
            nested_state = state.get(key)
            if nested_state is None:
                nested_state = {}
            if not isinstance(nested_state, typing.Mapping):
                self._store_error(
                    ["Existing nested value is not a mapping."], error_path
                )
                return
            nested_state = dict(nested_state)
            nested_loader = self._child_loader(field_obj.schema, field_obj.unknown)
            nested_loader._apply_object(
                field_obj.schema,
                nested_state,
                raw_value,
                path=path,
                error_path=error_path,
            )
            state[key] = nested_state
            return
        if (
            isinstance(field_obj, List)
            and isinstance(field_obj.inner, Nested)
            and self.row_keys.get(_join_path(path))
        ):
            self._apply_keyed_rows(
                field_obj, key, state, raw_value, path, error_path,
                row_key=self.row_keys[_join_path(path)],
            )
            return
        self._deserialize_scalar(field_obj, key, state, raw_value, path, error_path)

    def _deserialize_scalar(
        self,
        field_obj: Field,
        key: str,
        state: dict[str, typing.Any],
        raw_value: typing.Any,
        path: tuple[str, ...],
        error_path: tuple[str, ...],
    ) -> None:
        try:
            value = field_obj.deserialize(raw_value, path[-1], {})
        except ValidationError as err:
            self._store_error(err.messages, error_path)
            return
        state[key] = value
        operation = CLEAR if _is_clear_value(raw_value, value) else SET
        self._record(path, operation, value)

    def _apply_keyed_rows(
        self,
        list_field: List,
        key: str,
        state: dict[str, typing.Any],
        raw_value: typing.Any,
        path: tuple[str, ...],
        error_path: tuple[str, ...],
        *,
        row_key: str,
    ) -> None:
        if not is_sequence_but_not_string(raw_value):
            try:
                list_field.deserialize(raw_value, path[-1], {})
            except ValidationError as err:
                self._store_error(err.messages, error_path)
            return
        rows = list(state.get(key) or [])
        nested_schema = list_field.inner.schema
        index_by_key = self._index_rows(rows, row_key)
        seen: dict[typing.Any, int] = {}
        for submitted_index, row_patch in enumerate(raw_value):
            submitted_error_path = (*error_path, str(submitted_index))
            if not isinstance(row_patch, typing.Mapping):
                self._store_error(
                    [nested_schema.error_messages["type"]],
                    submitted_error_path,
                )
                continue
            if row_key not in row_patch:
                self._store_error(
                    [f"Row key '{row_key}' is required to locate a row."],
                    (*submitted_error_path, row_key),
                )
                continue
            key_value = row_patch[row_key]
            if key_value in seen:
                self._store_error(
                    [
                        f"Duplicate row key {key_value!r}; first used at index "
                        f"{seen[key_value]}."
                    ],
                    (*submitted_error_path, row_key),
                )
                continue
            seen[key_value] = submitted_index
            target_index = index_by_key.get(key_value)
            if target_index is None:
                self._store_error(
                    [f"No row with {row_key}={key_value!r}."],
                    (*submitted_error_path, row_key),
                )
                continue
            row_state = rows[target_index]
            row_state = dict(row_state) if isinstance(row_state, typing.Mapping) else {}
            row_path = (*path, str(target_index))
            nested_loader = self._child_loader(
                nested_schema, list_field.inner.unknown
            )
            nested_loader._apply_object(
                nested_schema,
                row_state,
                row_patch,
                path=row_path,
                error_path=submitted_error_path,
                skip_fields=(row_key,),
            )
            rows[target_index] = row_state
        state[key] = rows

    def _index_rows(
        self, rows: typing.Sequence[typing.Any], row_key: str
    ) -> dict[typing.Any, int]:
        index_by_key: dict[typing.Any, int] = {}
        for index, row in enumerate(rows):
            if isinstance(row, typing.Mapping) and row_key in row:
                index_by_key[row[row_key]] = index
        return index_by_key

    def _record(
        self, path: tuple[str, ...], operation: str, value: typing.Any
    ) -> None:
        self.operations.append(
            {"path": _join_path(path), "op": operation, "value": value}
        )


def _is_clear_value(raw_value: typing.Any, loaded_value: typing.Any) -> bool:
    if isinstance(raw_value, str):
        return raw_value == ""
    if is_sequence_but_not_string(raw_value):
        return len(raw_value) == 0
    if isinstance(raw_value, typing.Mapping):
        return len(raw_value) == 0
    return raw_value is None and loaded_value is None


def _join_path(path: tuple[str, ...]) -> str:
    return ".".join(path)


def _nest_messages(
    path: tuple[str, ...], messages: typing.Any
) -> dict[str, typing.Any]:
    head, *tail = path
    key: typing.Any = int(head) if head.isdigit() else head
    if not tail:
        return {key: messages}
    return {key: _nest_messages(tuple(tail), messages)}


def patch_load(
    schema: Schema,
    patch: typing.Mapping[str, typing.Any],
    *,
    current: typing.Mapping[str, typing.Any] | None = None,
    unknown: str | None = None,
    row_keys: typing.Mapping[str, str] | None = None,
) -> PatchResult:
    """Load a PATCH payload against ``current`` without full-replacement semantics.

    :param schema: Schema describing both the current state and the patch shape.
    :param patch: The partial payload. Missing keys are no-ops; explicit values
        go through the regular field deserialization; :data:`RESET` restores the
        field ``load_default``; :data:`DELETE` removes the key.
    :param current: The existing loaded state. It is never mutated.
    :param unknown: Override the schema's ``unknown`` option for this call.
    :param row_keys: Mapping of dotted ``List(Nested(...))`` field paths to the
        attribute used as the explicit row key. Rows in the patch are located by
        this key instead of their list position.
    :return: A :class:`PatchResult` with the new state and the field operations.
    :raise ValidationError: If any provided value fails validation, a row key is
        duplicated or missing, or an unknown field is passed. On failure
        ``current`` is left exactly as it was before the call.
    """
    if not isinstance(patch, typing.Mapping):
        raise ValidationError([schema.error_messages["type"]], data=patch)
    working_copy = copy.deepcopy(dict(current or {}))
    loader = _PatchLoader(schema, unknown=unknown, row_keys=row_keys)
    if schema._hooks[PRE_LOAD]:
        processed_patch = schema._invoke_load_processors(
            PRE_LOAD,
            patch,
            many=False,
            original_data=patch,
            partial=True,
            unknown=loader.unknown,
        )
        if not isinstance(processed_patch, typing.Mapping):
            raise ValidationError([schema.error_messages["type"]], data=patch)
        patch = processed_patch
    loader._apply_object(schema, working_copy, patch, path=())
    if loader.error_store.errors:
        raise ValidationError(loader.error_store.errors, data=patch)
    schema._invoke_field_validators(
        error_store=loader.error_store, data=working_copy, many=False
    )
    if schema._hooks[VALIDATES_SCHEMA]:
        field_errors = bool(loader.error_store.errors)
        schema._invoke_schema_validators(
            error_store=loader.error_store,
            pass_collection=True,
            data=working_copy,
            original_data=patch,
            many=False,
            partial=True,
            unknown=loader.unknown,
            field_errors=field_errors,
        )
        schema._invoke_schema_validators(
            error_store=loader.error_store,
            pass_collection=False,
            data=working_copy,
            original_data=patch,
            many=False,
            partial=True,
            unknown=loader.unknown,
            field_errors=field_errors,
        )
    if loader.error_store.errors:
        raise ValidationError(loader.error_store.errors, data=patch)
    if schema._hooks[POST_LOAD]:
        working_copy = schema._invoke_load_processors(
            POST_LOAD,
            working_copy,
            many=False,
            original_data=patch,
            partial=True,
            unknown=loader.unknown,
        )
    return PatchResult(data=working_copy, operations=loader.operations)


class PatchSchema(Schema):
    """:class:`~marshmallow.Schema` with an extra :meth:`patch_load` entry point.

    Inherits the unchanged, full-replacement :meth:`load` behavior; PATCH support
    is purely additive.
    """

    def patch_load(
        self,
        patch: typing.Mapping[str, typing.Any],
        *,
        current: typing.Mapping[str, typing.Any] | None = None,
        unknown: str | None = None,
        row_keys: typing.Mapping[str, str] | None = None,
    ) -> PatchResult:
        """See :func:`marshmallow.patch.patch_load`."""
        return patch_load(
            self, patch, current=current, unknown=unknown, row_keys=row_keys
        )
