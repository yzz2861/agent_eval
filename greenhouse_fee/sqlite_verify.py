from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field as dataclass_field
from decimal import Decimal
from typing import List, Optional, Sequence

from pypika import Field, SQLLiteQuery, Table
from pypika.terms import Case

from .analysis import CaseAnalysis, Prediction, analyze_case, field_name as column_name


def _plain_value(value: object):
    if isinstance(value, Decimal):
        return float(value)
    return value


def _equal(left: object, right: object) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return abs(float(left) - float(right)) <= 1e-9
    return left == right


def _display(value: object) -> str:
    if value is None:
        return "NULL"
    return repr(value)


@dataclass
class SampleVerification:
    index: int
    sample: object
    sqlite_value: object
    sqlite_result: object
    prediction: Prediction
    matches: Optional[bool]
    note: str = ""

    @property
    def certain(self) -> bool:
        return self.prediction.certain and self.prediction.result_resolved

    def to_dict(self) -> dict:
        data = {
            "sample": self.sample if self.sample is not None else None,
            "sqlite_value": _plain_value(self.sqlite_value),
            "sqlite_result": _plain_value(self.sqlite_result),
            "predicted_branch": self.prediction.branch,
            "predicted_result": _plain_value(
                None if self.prediction.result is None else self.prediction.result
            ),
            "prediction_certain": self.certain,
            "matches": self.matches,
        }
        if self.note:
            data["note"] = self.note
        return data


@dataclass
class VerificationReport:
    sql: str
    rows: List[SampleVerification]
    mismatches: int = 0
    unresolved: int = 0
    all_certain_match: bool = True
    notes: List[str] = dataclass_field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "sql": self.sql,
            "rows": [row.to_dict() for row in self.rows],
            "mismatches": self.mismatches,
            "unresolved": self.unresolved,
            "all_certain_match": self.all_certain_match,
            "notes": self.notes,
        }


def verify_with_sqlite(
    case: Case,
    samples: Sequence[object],
    analysis: Optional[CaseAnalysis] = None,
    table_name: str = "greenhouse",
    field_name: object = "temp_diff",
) -> VerificationReport:
    """Execute the exact PyPika CASE against SQLite and compare predictions."""

    field_name = column_name(field_name)
    analysis = analysis if analysis is not None else analyze_case(case, field=field_name)

    connection = sqlite3.connect(":memory:")
    try:
        table = Table(table_name)
        id_field = Field("id", table=table)
        value_field = Field(field_name, table=table)

        create_sql = 'CREATE TABLE "%s" ("id" INTEGER PRIMARY KEY, "%s" REAL)' % (
            table_name.replace('"', '""'),
            field_name.replace('"', '""'),
        )
        connection.execute(create_sql)
        connection.executemany(
            'INSERT INTO "%s" ("id", "%s") VALUES (?, ?)' % (
                table_name.replace('"', '""'),
                field_name.replace('"', '""'),
            ),
            [(index, _plain_value(sample)) for index, sample in enumerate(samples)],
        )

        query = (
            SQLLiteQuery.from_(table)
            .select(id_field, value_field, case.as_("fee_tier"))
            .orderby(id_field)
        )
        sql = query.get_sql()
        result_rows = connection.execute(sql).fetchall()
    finally:
        connection.close()

    rows: List[SampleVerification] = []
    mismatches = 0
    unresolved = 0

    for row_index, sqlite_value, sqlite_result in result_rows:
        sample = samples[int(row_index)]
        prediction = analysis.predict(sample)

        note_bits: List[str] = []
        if not prediction.result_resolved:
            notes_extra = "static prediction cannot resolve the result expression"
            note_bits.append(notes_extra)
        if not prediction.certain:
            note_bits.append("an unsupported WHEN makes the branch uncertain")

        if prediction.certain and prediction.result_resolved:
            matches = _equal(prediction.result, sqlite_result)
            if not matches:
                mismatches += 1
                note_bits.append("SQLite result disagrees with the static analysis")
        else:
            matches = None
            unresolved += 1

        rows.append(
            SampleVerification(
                index=int(row_index),
                sample=sample,
                sqlite_value=sqlite_value,
                sqlite_result=sqlite_result,
                prediction=prediction,
                matches=matches,
                note="; ".join(note_bits),
            )
        )

    return VerificationReport(
        sql=sql,
        rows=rows,
        mismatches=mismatches,
        unresolved=unresolved,
        all_certain_match=mismatches == 0,
    )


def render_verification(report: VerificationReport) -> str:
    lines: List[str] = []
    lines.append("SQLite verification")
    lines.append("=" * 40)
    lines.append("SELECT: %s" % report.sql)
    lines.append("")
    lines.append("%-10s %-10s %-14s %-12s %-10s %s" % ("sample", "stored", "sqlite", "predicted", "WHEN", "match"))
    for row in report.rows:
        match_text = "n/a" if row.matches is None else ("yes" if row.matches else "NO")
        lines.append(
            "%-10s %-10s %-14s %-12s %-10s %s"
            % (
                _display(row.sample),
                _display(row.sqlite_value),
                _display(row.sqlite_result),
                _display(row.prediction.result),
                row.prediction.branch,
                match_text,
            )
        )
        if row.note:
            lines.append("           note: %s" % row.note)
    lines.append("")
    lines.append("mismatches: %d, unresolved: %d, all certain rows match: %s" % (
        report.mismatches,
        report.unresolved,
        report.all_certain_match,
    ))
    return "\n".join(lines)
