from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from pypika import Case, Field, SQLLiteQuery, Table
from pypika.queries import QueryBuilder


GREENHOUSE_TABLE = "greenhouse"
GREENHOUSE_FIELD = "temp_diff"
GREENHOUSE_BOUNDARIES = (0.0, 2.0, 5.0)

# Deliberately supplied boundary/probe samples for the offline review.
GREENHOUSE_SAMPLES = [
    None,
    -1.0,
    -0.5,
    0.0,
    0.5,
    1.0,
    1.5,
    2.0,
    2.5,
    3.0,
    4.5,
    5.0,
    5.5,
    7.0,
    10.0,
]


@dataclass(frozen=True)
class GreenhouseFeeInterface:
    """The greenhouse-fee interface that owns the original PyPika builder."""

    table_name: str = GREENHOUSE_TABLE
    field_name: str = GREENHOUSE_FIELD

    @property
    def table(self) -> Table:
        return Table(self.table_name)

    @property
    def field(self) -> Field:
        return Field(self.field_name, table=self.table)

    def build_case(self) -> Case:
        diff = self.field
        return (
            Case()
            .when(diff >= 5, "high")
            .when(diff >= 2, "mid")
            .when(diff >= 0, "low")
            # Offline this tier was expected to charge warm-but-low differences.
            # It is completely shadowed by the preceding diff >= 0 branch.
            .when(diff >= 0, "zero")
            .when(diff < 0, "negative")
            .else_("unbilled")
        )

    def build_query(self, case: Optional[Case] = None) -> QueryBuilder:
        case = case if case is not None else self.build_case()
        table = self.table
        field = Field(self.field_name, table=table)
        return SQLLiteQuery.from_(table).select(field, case.as_("fee_tier"))


def build_greenhouse_fee_case() -> Case:
    return GreenhouseFeeInterface().build_case()


def build_greenhouse_fee_query(case: Optional[Case] = None) -> QueryBuilder:
    return GreenhouseFeeInterface().build_query(case)
