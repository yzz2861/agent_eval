# Copyright Amethyst Reese
# Licensed under the MIT license

"""Explicit connection-local type adaptation for aiosqlite.

The sqlite3 adapter and converter registries are process-wide.  They are
not suitable when concurrent async tasks need different interpretations of
the same SQLite type name.  TypePolicy keeps the write encoders and result
decoders on explicit policy objects.

A policy can be installed as a connection default with aiosqlite.connect and
overridden for an individual Connection.execute or Cursor.execute call.
Call mappings take precedence over connection mappings.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any, Callable, Optional, Union

SQLiteScalar = Optional[Union[str, int, float, bytes]]
Encoder = Callable[[Any], SQLiteScalar]
Decoder = Callable[[SQLiteScalar], Any]
Recorder = Callable[["AdoptionRecord"], None]


@dataclass(frozen=True)
class AdoptionRecord:
    """One encoder or decoder selected for a concrete call."""

    phase: str
    policy: Optional[str]
    target: Optional[str]
    type_name: Optional[str]
    input_type: str
    output_type: Optional[str] = None


class AdoptionLog:
    """Collect AdoptionRecord objects from one or more policies."""

    def __init__(self) -> None:
        self.records: list[AdoptionRecord] = []

    def record(self, record: AdoptionRecord) -> None:
        self.records.append(record)

    def adopted_types(self, phase: Optional[str] = None) -> list[str]:
        records = self.records
        if phase is not None:
            records = [record for record in records if record.phase == phase]
        return [record.output_type or record.input_type for record in records]

    def as_dicts(self) -> list[dict[str, Any]]:
        return [asdict(record) for record in self.records]


class TypePolicy:
    """Connection-local mappings for encoding parameters and decoding rows.

    adapters encodes Python values before binding.  Keys are Python types,
    with base classes also matched through the value MRO.

    converters decodes SQLite values.  Keys are explicit SQLite type tags.
    column_types binds result column names to those tags; this is necessary
    because sqlite3 cursor descriptions do not expose declared column types
    portably.  column_decoders provides a direct per-column decoder without
    going through a type tag.
    """

    def __init__(
        self,
        *,
        name: Optional[str] = None,
        adapters: Optional[Mapping[type[Any], Encoder]] = None,
        converters: Optional[Mapping[str, Decoder]] = None,
        column_types: Optional[Mapping[str, str]] = None,
        column_decoders: Optional[Mapping[str, Decoder]] = None,
        recorder: Optional[Recorder] = None,
    ) -> None:
        self.name = name
        self.adapters: dict[type[Any], Encoder] = dict(adapters or {})
        self.converters: dict[str, Decoder] = dict(converters or {})
        self.column_types: dict[str, str] = dict(column_types or {})
        self.column_decoders: dict[str, Decoder] = dict(column_decoders or {})
        self.recorder = recorder

    @classmethod
    def for_type(
        cls,
        type_name: str,
        *,
        name: Optional[str] = None,
        encode: Optional[Encoder] = None,
        decode: Optional[Decoder] = None,
        python_types: Sequence[type[Any]] = (),
        columns: Sequence[str] = (),
        recorder: Optional[Recorder] = None,
    ) -> "TypePolicy":
        """Create a policy bound to one SQLite type and optional columns."""
        adapters: dict[type[Any], Encoder] = {}
        if encode is not None:
            for python_type in python_types:
                adapters[python_type] = encode

        converters: dict[str, Decoder] = {}
        if decode is not None:
            converters[type_name] = decode

        column_types = {column: type_name for column in columns}

        return cls(
            name=name or type_name,
            adapters=adapters,
            converters=converters,
            column_types=column_types,
            recorder=recorder,
        )


class ResolvedTypePolicy:
    """A connection policy layered with an optional per-call override."""

    def __init__(
        self,
        preset: Optional[TypePolicy],
        override: Optional[TypePolicy],
    ) -> None:
        self.preset = preset
        self.override = override

        if override is not None and override.name is not None:
            self.name: Optional[str] = override.name
        elif preset is not None:
            self.name = preset.name
        else:
            self.name = None

        self.adapters: dict[type[Any], Encoder] = {}
        self.converters: dict[str, Decoder] = {}
        self.column_types: dict[str, str] = {}
        self.column_decoders: dict[str, Decoder] = {}
        self.recorders: list[Recorder] = []

        for policy in (preset, override):
            if policy is None:
                continue
            self.adapters.update(policy.adapters)
            self.converters.update(policy.converters)
            self.column_types.update(policy.column_types)
            self.column_decoders.update(policy.column_decoders)
            if policy.recorder is not None:
                self.recorders.append(policy.recorder)

    def record(self, record: AdoptionRecord) -> None:
        for recorder in self.recorders:
            recorder(record)

    def encode_parameters(self, parameters: Any) -> Any:
        """Encode mapping or sequence parameters using this effective policy."""
        if parameters is None:
            return []
        if isinstance(parameters, Mapping):
            return {
                key: self.encode_value(value, target=str(key))
                for key, value in parameters.items()
            }
        if isinstance(parameters, (str, bytes)):
            return parameters

        try:
            return [self.encode_value(value) for value in parameters]
        except TypeError:
            return parameters

    def encode_parameter_sets(
        self, parameter_sets: Iterable[Iterable[Any]]
    ) -> list[Any]:
        return [self.encode_parameters(parameters) for parameters in parameter_sets]

    def encode_value(self, value: Any, target: Optional[str] = None) -> Any:
        if value is None:
            return None

        value_type = type(value)
        encoder = self._find_adapter(value_type)
        if encoder is None:
            return value

        encoded = encoder(value)
        output_type = type(encoded).__name__ if encoded is not None else "NoneType"
        self.record(
            AdoptionRecord(
                phase="write",
                policy=self.name,
                target=target,
                type_name=None,
                input_type=value_type.__name__,
                output_type=output_type,
            )
        )
        return encoded

    def decode_value(self, value: Any, *, column: Optional[str] = None) -> Any:
        decoder, type_name = self._find_decoder(column)
        if decoder is None:
            return value

        decoded = decoder(value)
        output_type = type(decoded).__name__ if decoded is not None else "NoneType"
        self.record(
            AdoptionRecord(
                phase="read",
                policy=self.name,
                target=column,
                type_name=type_name,
                input_type=type(value).__name__,
                output_type=output_type,
            )
        )
        return decoded

    def decode_row(
        self,
        row: Any,
        description: Optional[Sequence[tuple[Any, ...]]],
        row_factory: Optional[Callable[..., Any]] = None,
        cursor: Any = None,
    ) -> Any:
        columns = [column[0] for column in description] if description else []
        if not any(self._find_decoder(column)[0] is not None for column in columns):
            return row

        values = _row_values(row, columns)
        decoded_values = [
            self.decode_value(
                value,
                column=columns[index] if index < len(columns) else None,
            )
            for index, value in enumerate(values)
        ]
        return _rebuild_row(decoded_values, cursor, row_factory)

    def decode_rows(
        self,
        rows: Iterable[Any],
        description: Optional[Sequence[tuple[Any, ...]]],
        row_factory: Optional[Callable[..., Any]] = None,
        cursor: Any = None,
    ) -> list[Any]:
        return [self.decode_row(row, description, row_factory, cursor) for row in rows]

    def _find_adapter(self, value_type: type[Any]) -> Optional[Encoder]:
        for base_type in value_type.__mro__:
            encoder = self.adapters.get(base_type)
            if encoder is not None:
                return encoder
        return None

    def _find_decoder(
        self, column: Optional[str]
    ) -> tuple[Optional[Decoder], Optional[str]]:
        if column is None:
            return None, None

        column_decoder = self.column_decoders.get(column)
        if column_decoder is not None:
            return column_decoder, column

        type_name = self.column_types.get(column)
        if type_name is not None:
            decoder = self.converters.get(type_name)
            if decoder is not None:
                return decoder, type_name

        column_converter = self.converters.get(column)
        if column_converter is not None:
            return column_converter, column

        return None, None


def resolve_type_policy(
    preset: Optional[TypePolicy],
    override: Optional[TypePolicy],
) -> Optional[ResolvedTypePolicy]:
    """Layer a connection preset and an optional per-call override."""
    if preset is None and override is None:
        return None
    return ResolvedTypePolicy(preset, override)


def _row_values(row: Any, columns: Sequence[str]) -> tuple[Any, ...]:
    if isinstance(row, Mapping):
        return tuple(row[column] for column in columns)

    values: list[Any] = []
    for index, column in enumerate(columns):
        try:
            values.append(row[index])
        except (IndexError, KeyError, TypeError):
            try:
                values.append(row[column])
            except (IndexError, KeyError, TypeError):
                values.append(None)
    return tuple(values)


def _rebuild_row(
    values: Sequence[Any],
    cursor: Any,
    row_factory: Optional[Callable[..., Any]],
) -> Any:
    if row_factory is None:
        return tuple(values)
    if row_factory is sqlite3.Row:
        return sqlite3.Row(cursor, tuple(values))
    return row_factory(cursor, values)
