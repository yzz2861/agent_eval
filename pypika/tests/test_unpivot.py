import sqlite3
import unittest

from pypika import (
    ColumnToRow,
    ColumnToRowRelation,
    ColumnToRows,
    Dialects,
    MSSQLQuery,
    SQLLiteQuery,
    Table,
    Unpivot,
    column_to_row,
    unpivot,
)
from pypika.unpivot import UnpivotMetric, UnpivotRelation


class UnpivotRelationSqlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reports = Table("water_quality_report", alias="r")
        self.sites = Table("monitoring_site", alias="s")
        self.catalog = Table("metric_catalog", alias="m")

    def relation(self, **overrides) -> UnpivotRelation:
        options = {
            "source": self.reports,
            "metrics": [
                UnpivotMetric("ph", self.reports.ph),
                UnpivotMetric("dissolved_oxygen", self.reports.do),
                UnpivotMetric("cod", self.reports.cod),
            ],
            "key_columns": [self.reports.site_id, self.reports.site_code],
            "alias": "wq_metric",
            "keep_nulls": True,
        }
        options.update(overrides)
        return UnpivotRelation(**options)

    def test_sqlite_renders_portable_union_all_relation(self) -> None:
        relation = self.relation(dialect=Dialects.SQLLITE)
        expected = (
            """(SELECT "r"."site_id","r"."site_code",'ph' "metric_name","r"."ph" "metric_value" """
            """FROM "water_quality_report" "r" UNION ALL SELECT "r"."site_id","r"."site_code","""
            """'dissolved_oxygen',"r"."do" FROM "water_quality_report" "r" UNION ALL SELECT """
            '''"r"."site_id","r"."site_code",'cod',"r"."cod" '''
            '''FROM "water_quality_report" "r") "wq_metric"'''
        )

        self.assertEqual(expected, str(relation))
        self.assertNotIn("UNPIVOT", str(relation).upper())

    def test_drop_nulls_adds_a_filter_to_each_branch(self) -> None:
        relation = self.relation(keep_nulls=False)
        sql = relation.get_sql(with_alias=True, subquery=True, quote_char='"')

        self.assertEqual(3, sql.count(" IS NOT NULL"))
        self.assertIn('WHERE "r"."ph" IS NOT NULL', sql)
        self.assertIn('WHERE "r"."do" IS NOT NULL', sql)
        self.assertIn('WHERE "r"."cod" IS NOT NULL', sql)

    def test_custom_output_aliases_and_expressions(self) -> None:
        relation = UnpivotRelation(
            self.reports,
            {"pH": (self.reports.ph + 0.1).as_("ph_adjusted"), "DO": self.reports.do},
            key_columns=[self.reports.site_id],
            name_column="indicator_name",
            value_column="indicator_value",
            alias="indicator_rows",
            keep_nulls=True,
        )

        sql = str(relation)
        self.assertIn("'pH'", sql)
        self.assertIn('"indicator_name"', sql)
        self.assertIn('"r"."ph"+0.1 "indicator_value"', sql)
        self.assertNotIn("ph_adjusted", sql)
        self.assertIn("'DO'", sql)
        self.assertIn('"r"."do"', sql)

        query = (
            SQLLiteQuery.from_(self.sites)
            .join(relation)
            .on(self.sites.site_id == relation.site_id)
            .select(self.sites.site_name, relation.indicator_name, relation.indicator_value)
        )
        self.assertIn('"indicator_rows"."indicator_name"', str(query))
        self.assertIn('"indicator_rows"."indicator_value"', str(query))

    def test_composite_site_key_join_renders_both_conditions(self) -> None:
        relation = self.relation()
        query = (
            SQLLiteQuery.from_(self.sites)
            .join(relation)
            .on((self.sites.site_id == relation.site_id) & (self.sites.site_code == relation.site_code))
            .select(self.sites.site_name, relation.metric_name, relation.metric_value)
        )

        sql = str(query)
        self.assertIn('JOIN (SELECT "r"."site_id","r"."site_code"', sql)
        self.assertIn(
            'ON "s"."site_id"="wq_metric"."site_id" ' 'AND "s"."site_code"="wq_metric"."site_code"',
            sql,
        )

    def test_oracle_renders_native_unpivot_with_include_nulls(self) -> None:
        relation = self.relation(dialect=Dialects.ORACLE)
        sql = relation.get_sql(with_alias=True)

        expected = (
            "water_quality_report r UNPIVOT INCLUDE NULLS "
            "(metric_value FOR metric_name IN "
            "(r.ph, r.do AS 'dissolved_oxygen', r.cod)) wq_metric"
        )
        self.assertEqual(expected, sql)

    def test_mssql_renders_native_primitive_for_matching_names(self) -> None:
        relation = UnpivotRelation(
            self.reports,
            [self.reports.ph, self.reports.do, self.reports.cod],
            key_columns=[self.reports.site_id, self.reports.site_code],
            alias="wq_metric",
            keep_nulls=False,
        )
        query = (
            MSSQLQuery.from_(self.sites)
            .join(relation)
            .on((self.sites.site_id == relation.site_id) & (self.sites.site_code == relation.site_code))
            .select("*")
        )

        self.assertIn(
            'JOIN "water_quality_report" "r" UNPIVOT '
            '("metric_value" FOR "metric_name" IN ("r"."ph", "r"."do", "r"."cod")) '
            '"wq_metric" ON',
            str(query),
        )

    def test_native_rendering_can_be_disabled(self) -> None:
        relation = self.relation(dialect=Dialects.ORACLE, use_native=False)
        self.assertIn("UNION ALL", str(relation))
        self.assertNotIn("UNPIVOT", str(relation).upper())

    def test_public_constructors_and_validation(self) -> None:
        self.assertIs(Unpivot, UnpivotRelation)
        self.assertIs(ColumnToRow, UnpivotRelation)
        self.assertIs(ColumnToRows, UnpivotRelation)
        self.assertIs(ColumnToRowRelation, UnpivotRelation)
        self.assertIs(unpivot, column_to_row)
        relation = column_to_row("reports", ["ph"], key_columns=["site_id"], alias="rows")
        self.assertIsInstance(relation, UnpivotRelation)
        self.assertIsInstance(ColumnToRow("reports", ["ph"], alias="rows"), UnpivotRelation)

        with self.assertRaises(ValueError):
            UnpivotRelation(self.reports, [])
        with self.assertRaises(ValueError):
            UnpivotRelation(
                self.reports,
                [UnpivotMetric("ph", self.reports.ph), UnpivotMetric("ph", self.reports.cod)],
            )


class UnpivotRelationSqliteExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript("""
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
            INSERT INTO water_quality_report VALUES
                (1, 'S001', 'WH-01', '2026-12-03 08:00', 7.2, 7.2, NULL);
            INSERT INTO metric_catalog VALUES
                ('ph', 'pH', ''),
                ('dissolved_oxygen', '溶解氧', 'mg/L'),
                ('cod', '化学需氧量', 'mg/L');
            """)

    def tearDown(self) -> None:
        self.connection.close()

    def relation(self, **overrides) -> UnpivotRelation:
        report = Table("water_quality_report", alias="r")
        options = {
            "source": report,
            "metrics": {
                "ph": report.ph,
                "dissolved_oxygen": report.do,
                "cod": report.cod,
            },
            "key_columns": [report.site_id, report.site_code],
            "alias": "wq_metric",
            "keep_nulls": True,
        }
        options.update(overrides)
        return UnpivotRelation(**options)

    def test_demo_row_expands_null_and_two_equal_values(self) -> None:
        relation = self.relation()
        query = SQLLiteQuery.from_(relation).select("*").orderby(relation.metric_name)

        rows = self.connection.execute(str(query)).fetchall()

        self.assertEqual(
            [row["metric_name"] for row in rows],
            ["cod", "dissolved_oxygen", "ph"],
        )
        self.assertIsNone(rows[0]["metric_value"])
        self.assertEqual([rows[1]["metric_value"], rows[2]["metric_value"]], [7.2, 7.2])
        self.assertEqual(
            [(row["site_id"], row["site_code"]) for row in rows],
            [("S001", "WH-01")] * 3,
        )

    def test_filter_keeps_the_two_equal_non_null_metrics(self) -> None:
        relation = self.relation()
        query = (
            SQLLiteQuery.from_(relation)
            .select(relation.site_id, relation.site_code, relation.metric_name, relation.metric_value)
            .where(relation.metric_value == 7.2)
            .orderby(relation.metric_name)
        )

        rows = self.connection.execute(str(query)).fetchall()

        self.assertEqual(
            [tuple(row) for row in rows],
            [
                ("S001", "WH-01", "dissolved_oxygen", 7.2),
                ("S001", "WH-01", "ph", 7.2),
            ],
        )

    def test_composite_join_with_site_and_metric_catalog(self) -> None:
        site = Table("monitoring_site", alias="s")
        catalog = Table("metric_catalog", alias="m")
        relation = self.relation()
        query = (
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

        rows = self.connection.execute(str(query)).fetchall()

        self.assertEqual(len(rows), 2)
        self.assertEqual({row["metric_name"] for row in rows}, {"ph", "dissolved_oxygen"})
        self.assertEqual({row["site_name"] for row in rows}, {"清河一号站"})
        self.assertEqual(
            {(row["metric_name"], row["metric_label"], row["unit"], row["metric_value"]) for row in rows},
            {
                ("ph", "pH", "", 7.2),
                ("dissolved_oxygen", "溶解氧", "mg/L", 7.2),
            },
        )

    def test_drop_nulls_executes_without_cod_row(self) -> None:
        relation = self.relation(keep_nulls=False)
        query = (
            SQLLiteQuery.from_(relation)
            .select(relation.metric_name, relation.metric_value)
            .orderby(relation.metric_name)
        )

        rows = self.connection.execute(str(query)).fetchall()

        self.assertEqual([tuple(row) for row in rows], [("dissolved_oxygen", 7.2), ("ph", 7.2)])
