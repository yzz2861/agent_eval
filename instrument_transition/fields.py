"""Peewee custom field for the two-layout instrument reading transition.

The field's own physical column is the new structured exact-decimal column
(declared as ``TEXT`` so SQLite does not apply NUMERIC affinity and coerce
high-precision Decimal strings to ``float``).  The field definition also names
the legacy concatenated-text column and the separate unit column.

Overriding ``__eq__`` makes the ordinary Peewee equality query

.. code-block:: python

    InstrumentReading.value == Decimal("23.45")

generate a single SQL expression that matches *both* new Decimal+unit rows and
old ``"23.45 V"`` text rows.  The same expression backs the migration's
expression indexes, so the union query is index-assisted on both branches.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Optional, Tuple, Union

from peewee import (
    CharField,
    Column,
    Expression,
    Field,
    FieldAccessor,
    OP,
    SqliteDatabase,
    fn,
)

from .parsing import (
    CANON_DECIMAL_UDF,
    LEGACY_UNIT_UDF,
    LEGACY_VALUE_UDF,
    canonical_decimal_key,
    exact_decimal_text,
    normalize_unit,
    udf_canon_decimal,
    udf_legacy_unit,
    udf_legacy_value,
)

ReadingTarget = Union[Decimal, str, int, Tuple[Any, Optional[str]]]


def install_reading_udfs(database: Any) -> None:
    """Register the parsing/canonicalization UDFs on a Peewee SQLite db.

    Accepts a :class:`~peewee.SqliteDatabase` or a
    :class:`~peewee.DatabaseProxy`.  The registration is idempotent per
    database instance.
    """
    db = getattr(database, "obj", database)
    if db is None or not isinstance(db, SqliteDatabase):
        return
    if getattr(db, "_instrument_transition_udfs_installed", False):
        return
    db.register_function(udf_canon_decimal, CANON_DECIMAL_UDF, 1,
                         deterministic=True)
    db.register_function(udf_legacy_value, LEGACY_VALUE_UDF, 1,
                         deterministic=True)
    db.register_function(udf_legacy_unit, LEGACY_UNIT_UDF, 1,
                         deterministic=True)
    try:
        db._instrument_transition_udfs_installed = True
    except AttributeError:
        # Defensive: a Database subclass with __slots__ would still work
        # because register_function itself stores everything in _functions.
        pass


class UnitDecimalField(Field):
    """Exact Decimal reading with transparent legacy-text compatibility.

    :param legacy_column: physical column holding the old ``"<number> <unit>"``
        text.  It is never written by the new program/migration.
    :param unit_column: physical column holding the new separate unit.
    """

    field_type = "TEXT"

    def __init__(self,
                 legacy_column: str = "reading_text",
                 unit_column: str = "unit",
                 canonical_udf: str = CANON_DECIMAL_UDF,
                 legacy_value_udf: str = LEGACY_VALUE_UDF,
                 legacy_unit_udf: str = LEGACY_UNIT_UDF,
                 **kwargs: Any) -> None:
        self.legacy_column_name = legacy_column
        self.unit_column_name = unit_column
        self.canonical_udf_name = canonical_udf
        self.legacy_value_udf_name = legacy_value_udf
        self.legacy_unit_udf_name = legacy_unit_udf
        super().__init__(**kwargs)

    # -- Peewee value conversion -----------------------------------------

    def db_value(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        return exact_decimal_text(value)

    def python_value(self, value: Any) -> Optional[Decimal]:
        if value is None:
            return None
        if isinstance(value, Decimal):
            return value
        return Decimal(str(value))

    # -- dual-layout equality --------------------------------------------

    def _resolved_database(self) -> Any:
        meta = getattr(self, "model", None)
        database = getattr(getattr(meta, "_meta", None), "database", None)
        return getattr(database, "obj", database)

    def ensure_udfs(self) -> None:
        """Make sure the query UDFs exist on the bound database connection."""
        install_reading_udfs(self._resolved_database())

    @staticmethod
    def _split_target(target: ReadingTarget,
                       unit: Optional[str]) -> Tuple[Any, Optional[str]]:
        if isinstance(target, (tuple, list)):
            if len(target) != 2:
                raise ValueError(
                    "A reading target tuple must be (value, unit), got %r"
                    % (target,))
            target, unit = target[0], target[1]
        if unit is not None:
            unit = normalize_unit(unit)
        return target, unit

    def match(self, target: ReadingTarget,
              unit: Optional[str] = None) -> Expression:
        """Build the dual-format equality expression.

        ``target`` may be a ``Decimal``/``str``/``int`` (value-only match,
        units are not constrained) or a ``(value, unit)`` pair.  Passing
        ``unit=...`` (or the pair form) constrains both layouts to the same
        dimension.
        """
        self.ensure_udfs()
        target, unit = self._split_target(target, unit)
        key = canonical_decimal_key(target)

        table = self.model._meta.table
        value_column = self.column
        unit_column = Column(table, self.unit_column_name)
        legacy_column = Column(table, self.legacy_column_name)

        canon_fn = getattr(fn, self.canonical_udf_name)
        legacy_value_fn = getattr(fn, self.legacy_value_udf_name)
        legacy_unit_fn = getattr(fn, self.legacy_unit_udf_name)

        new_branch = Expression(canon_fn(value_column), OP.EQ, key)
        legacy_branch = Expression(legacy_value_fn(legacy_column), OP.EQ, key)

        if unit is not None:
            new_branch = Expression(
                new_branch, OP.AND, Expression(unit_column, OP.EQ, unit))
            legacy_branch = Expression(
                legacy_branch, OP.AND,
                Expression(legacy_unit_fn(legacy_column), OP.EQ, unit))

        return Expression(new_branch, OP.OR, legacy_branch)

    def __eq__(self, other: Any) -> Expression:
        if other is None:
            return Expression(self, OP.IS, None)
        return self.match(other)

    def __ne__(self, other: Any) -> Expression:
        if other is None:
            return Expression(self, OP.IS_NOT, None)
        return ~self.match(other)


# ---------------------------------------------------------------------------
# Read-through accessor: expose the parsed Decimal for legacy-only rows too.
# Attached after the field class is defined; models.py is imported after this
# module, so Field.bind picks up the custom accessor class.
# ---------------------------------------------------------------------------
from peewee import FieldAccessor  # noqa: E402
from .parsing import parse_legacy_reading  # noqa: E402


class DualReadingAccessor(FieldAccessor):
    """Return the unified Decimal, parsing legacy text when value is NULL."""

    def __get__(self, instance, instance_type=None):
        if instance is None:
            return self.field
        value = instance.__data__.get(self.name)
        if value is not None:
            return value

        legacy_attr = None
        legacy_column = self.field.legacy_column_name
        for attr_name, model_field in self.field.model._meta.fields.items():
            if model_field.column_name == legacy_column:
                legacy_attr = attr_name
                break
        if legacy_attr is None:
            return value
        parsed = parse_legacy_reading(instance.__data__.get(legacy_attr))
        return parsed.value if parsed.ok else value


UnitDecimalField.accessor_class = DualReadingAccessor


class LegacyUnitAccessor(FieldAccessor):
    """Read the separate unit column, falling back to the legacy text unit."""

    def __get__(self, instance, instance_type=None):
        if instance is None:
            return self.field
        value = instance.__data__.get(self.name)
        if value is not None:
            return value
        legacy_attr = None
        legacy_column = getattr(self.field, "legacy_column_name",
                                "reading_text")
        for attr_name, model_field in self.field.model._meta.fields.items():
            if model_field.column_name == legacy_column:
                legacy_attr = attr_name
                break
        if legacy_attr is None:
            return value
        parsed = parse_legacy_reading(instance.__data__.get(legacy_attr))
        return parsed.unit if parsed.ok else value


class LegacyUnitField(CharField):
    """CharField for the new unit column with legacy-text read fallback."""

    accessor_class = LegacyUnitAccessor

    def __init__(self, legacy_column: str = "reading_text", **kwargs: Any):
        self.legacy_column_name = legacy_column
        super().__init__(**kwargs)
