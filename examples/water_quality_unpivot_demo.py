#!/usr/bin/env python3
"""Run the water-quality column-to-row demonstration with SQLite."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pypika import Dialects, SQLLiteQuery, Table
from pypika.unpivot import UnpivotRelation

SCHEMA = """
CREATE TABLE monitoring_site (
    site_id TEXT NOT NULL,
    site_code TEXT NOT NULL,
    site_name TEXT NOT NULL,
    region TEXT NOT NULL,
    PRIMARY KEY (site_id, site_code)
);

CREATE TABLE water_quality_report (
    report_id INTEGER PRIMARY KEY,
    site_id TEXT NOT NULL,
    site_code TEXT NOT NULL,
    reported_at TEXT NOT NULL,
    ph REAL,
    do REAL,
    cod REAL
);

CREATE TABLE metric_catalog (
    metric_name TEXT PRIMARY KEY,
    metric_label TEXT NOT NULL,
    unit TEXT NOT NULL
);

INSERT INTO monitoring_site VALUES
    ('S001', 'WH-01', '清河一号站', '华北');

-- ph and do are both 7.2; cod is the NULL indicator.
INSERT INTO water_quality_report VALUES
    (1, 'S001', 'WH-01', '2026-12-03 08:00:00', 7.2, 7.2, NULL);

INSERT INTO metric_catalog VALUES
    ('ph', 'pH', ''),
    ('dissolved_oxygen', '溶解氧', 'mg/L'),
    ('cod', '化学需氧量', 'mg/L');
"""


def build_relation(keep_nulls: bool = True) -> UnpivotRelation:
    report = Table("water_quality_report", alias="r")
    return UnpivotRelation(
        report,
        {
            "ph": report.ph,
            "dissolved_oxygen": report.do,
            "cod": report.cod,
        },
        key_columns=[report.site_id, report.site_code],
        name_column="metric_name",
        value_column="metric_value",
        alias="wq_metric",
        keep_nulls=keep_nulls,
    )


def show_query(title: str, query: object, connection: sqlite3.Connection) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    print(str(query))
    rows = connection.execute(str(query)).fetchall()
    for row in rows:
        print(dict(row))
    print(f"({len(rows)} rows)")


def main() -> None:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)

    relation = build_relation(keep_nulls=True)

    print("SQLite equivalent relation (executed)")
    print("--------------------------------------")
    print(relation)

    print("\nNative UNPIVOT rendering for Oracle-style dialects")
    print("---------------------------------------------------")
    print(relation.get_sql(dialect=Dialects.ORACLE, with_alias=True))

    expanded = SQLLiteQuery.from_(relation).select("*").orderby(relation.metric_name)
    show_query("1. Expand three indicator columns and retain NULL", expanded, connection)

    filtered = (
        SQLLiteQuery.from_(relation)
        .select(relation.site_id, relation.site_code, relation.metric_name, relation.metric_value)
        .where(relation.metric_value == 7.2)
        .orderby(relation.metric_name)
    )
    show_query("2. Filter the two equal 7.2 indicator values", filtered, connection)

    site = Table("monitoring_site", alias="s")
    catalog = Table("metric_catalog", alias="m")
    joined = (
        SQLLiteQuery.from_(site)
        .join(relation)
        .on((site.site_id == relation.site_id) & (site.site_code == relation.site_code))
        .join(catalog)
        .on(catalog.metric_name == relation.metric_name)
        .select(
            site.site_name,
            site.region,
            relation.site_id,
            relation.site_code,
            relation.metric_name,
            catalog.metric_label,
            catalog.unit,
            relation.metric_value,
        )
        .where(relation.metric_value.isnotnull() & (relation.metric_value >= 7.0))
        .orderby(relation.metric_name)
    )
    show_query("3. Join composite site key and metric catalog", joined, connection)

    dropped = build_relation(keep_nulls=False)
    dropped_query = (
        SQLLiteQuery.from_(dropped).select(dropped.metric_name, dropped.metric_value).orderby(dropped.metric_name)
    )
    show_query("4. Optional NULL exclusion equivalent relation", dropped_query, connection)

    connection.close()


if __name__ == "__main__":
    main()
