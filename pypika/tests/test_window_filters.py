import unittest

from pypika import Order, Query, Table
from pypika import analytics as an
from pypika.dialects import SQLLiteQuery


class NativeWindowFilterTests(unittest.TestCase):
    table = Table("voice_samples")

    def test_hidden_ranking_column_renders_qualify_only(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)

        query = (
            Query.from_(self.table)
            .select(self.table.id, self.table.locale, self.table.duration)
            .where(self.table.tag == "billing")
            .window_filter(row_number, row_number <= 3, alias="rn")
            .orderby(self.table.locale, self.table.id)
            .limit(10)
        )

        self.assertEqual(
            'SELECT "id","locale","duration" FROM "voice_samples" WHERE "tag"=\'billing\' '
            'QUALIFY ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration" DESC)<=3 '
            'ORDER BY "locale","id" LIMIT 10',
            str(query),
        )

    def test_exposed_ranking_column_is_projected(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)

        query = (
            Query.from_(self.table)
            .select(self.table.id)
            .window_filter(row_number, row_number <= 3, alias="rn", expose=True)
        )

        self.assertEqual(
            'SELECT "id",ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration" DESC) "rn" '
            'FROM "voice_samples" QUALIFY "rn"<=3',
            str(query),
        )

    def test_multiple_filters_are_composed_with_and(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)
        dense_rank = an.DenseRank().over(self.table.locale).orderby(self.table.duration, order=Order.desc)

        query = (
            Query.from_(self.table)
            .select(self.table.id)
            .window_filter(row_number, row_number <= 3, alias="rn")
            .window_filter(dense_rank, dense_rank > 1, alias="dr", expose=True)
        )

        self.assertEqual(
            'SELECT "id",DENSE_RANK() OVER(PARTITION BY "locale" ORDER BY "duration" DESC) "dr" '
            'FROM "voice_samples" QUALIFY ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration" DESC)<=3 '
            'AND "dr">1',
            str(query),
        )

    def test_default_alias_uses_term_alias_then_fallback(self):
        ranked = an.RowNumber().over(self.table.locale).orderby(self.table.duration).as_("my_rank")

        query = Query.from_(self.table).select(self.table.id).window_filter(ranked, ranked <= 3, expose=True)

        self.assertEqual(
            'SELECT "id",ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration") "my_rank" '
            'FROM "voice_samples" QUALIFY "my_rank"<=3',
            str(query),
        )

    def test_builder_is_immutable(self):
        row_number = an.RowNumber().over(self.table.locale)
        base = Query.from_(self.table).select(self.table.id)

        base.window_filter(row_number, row_number <= 3, alias="rn")

        self.assertEqual('SELECT "id" FROM "voice_samples"', str(base))


class SQLLiteWindowFilterTests(unittest.TestCase):
    table = Table("voice_samples")

    def test_hidden_ranking_column_uses_outer_query(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)

        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id, self.table.locale, self.table.duration)
            .where(self.table.tag == "billing")
            .window_filter(row_number, row_number <= 3, alias="rn")
            .orderby(self.table.locale, self.table.id)
            .limit(10)
        )

        self.assertEqual(
            'SELECT "sq0"."id","sq0"."locale","sq0"."duration" FROM ('
            'SELECT "id","locale","duration",ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration" DESC) '
            '"rn" FROM "voice_samples" WHERE "tag"=\'billing\' ORDER BY "locale","id"'
            ') "sq0" WHERE "sq0"."rn"<=3 ORDER BY "sq0"."locale","sq0"."id" LIMIT 10',
            str(query),
        )

    def test_exposed_ranking_column_is_selected_outermost(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)

        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id, self.table.locale, self.table.duration)
            .window_filter(row_number, row_number <= 3, alias="rn", expose=True)
        )

        self.assertEqual(
            'SELECT "sq0"."id","sq0"."locale","sq0"."duration","sq0"."rn" FROM ('
            'SELECT "id","locale","duration",ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration" DESC) '
            '"rn" FROM "voice_samples") "sq0" WHERE "sq0"."rn"<=3',
            str(query),
        )

    def test_star_projection_keeps_temporary_column_in_inner_query(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)

        query = (
            SQLLiteQuery.from_(self.table)
            .select("*")
            .window_filter(row_number, row_number <= 3, alias="rn", expose=True)
        )

        self.assertEqual(
            'SELECT "sq0".* FROM ('
            'SELECT *,ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration" DESC) "rn_window_rank" '
            'FROM "voice_samples") "sq0" WHERE "sq0"."rn_window_rank"<=3',
            str(query),
        )

    def test_temporary_column_alias_is_deduplicated_against_projected_column(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)

        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id, self.table.rn)
            .window_filter(row_number, row_number <= 3, alias="rn", expose=True)
        )

        self.assertEqual(
            'SELECT "sq0"."id","sq0"."rn","sq0"."rn" FROM ('
            'SELECT "id","rn",ROW_NUMBER() OVER(PARTITION BY "locale" ORDER BY "duration" DESC) "rn_window_rank" '
            'FROM "voice_samples") "sq0" WHERE "sq0"."rn_window_rank"<=3',
            str(query),
        )

    def test_unaliased_expression_is_materialized_with_generated_column(self):
        row_number = an.RowNumber().over(self.table.locale)

        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.locale, self.table.duration + 1)
            .window_filter(row_number, row_number <= 3, alias="rn")
        )

        self.assertEqual(
            'SELECT "sq0"."locale","sq0"."window_projection_0" FROM ('
            'SELECT "locale","duration"+1 "window_projection_0",ROW_NUMBER() OVER(PARTITION BY "locale") "rn" '
            'FROM "voice_samples") "sq0" WHERE "sq0"."rn"<=3',
            str(query),
        )

    def test_orderby_on_unprojected_field_stays_in_inner_query(self):
        row_number = an.RowNumber().over(self.table.locale)

        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id)
            .window_filter(row_number, row_number <= 3, alias="rn")
            .orderby(self.table.duration)
        )

        self.assertEqual(
            'SELECT "sq0"."id" FROM ('
            'SELECT "id",ROW_NUMBER() OVER(PARTITION BY "locale") "rn" FROM "voice_samples" ORDER BY "duration"'
            ') "sq0" WHERE "sq0"."rn"<=3',
            str(query),
        )

    def test_rendering_is_stable_across_calls(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)
        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id)
            .window_filter(row_number, row_number <= 3, alias="rn")
        )

        self.assertEqual(str(query), str(query))

    def test_replace_table_rewrites_inner_and_outer_query(self):
        source = Table("t1")
        target = Table("t2")
        row_number = an.RowNumber().over(source.locale)
        query = (
            SQLLiteQuery.from_(source)
            .select(source.id)
            .window_filter(row_number, row_number <= 3, alias="rn", expose=True)
            .replace_table(source, target)
        )

        self.assertEqual(
            'SELECT "sq0"."id","sq0"."rn" FROM ('
            'SELECT "id",ROW_NUMBER() OVER(PARTITION BY "locale") "rn" FROM "t2"'
            ') "sq0" WHERE "sq0"."rn"<=3',
            str(query),
        )

    def test_common_table_expression_stays_on_outer_query(self):
        region = Table("region")
        cte = Query.from_(region).select(region.id, region.locale)
        row_number = an.RowNumber().over(region.locale)
        query = (
            SQLLiteQuery.with_(cte, "reg")
            .from_(region)
            .select(region.id)
            .window_filter(row_number, row_number <= 3, alias="rn")
        )

        self.assertEqual(
            'WITH reg AS (SELECT "id","locale" FROM "region") SELECT "sq0"."id" FROM ('
            'SELECT "id",ROW_NUMBER() OVER(PARTITION BY "locale") "rn" FROM "region"'
            ') "sq0" WHERE "sq0"."rn"<=3',
            str(query),
        )


if __name__ == "__main__":
    unittest.main()
