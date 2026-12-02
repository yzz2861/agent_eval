import unittest

from pypika import AliasedQuery, Field, Query, Table
from pypika.analytics import Rank
from pypika.functions import Sum
from pypika.lineage import (
    ColumnLineage,
    LineageResult,
    UnsupportedQueryError,
    column_lineage,
)


class LineageTestCase(unittest.TestCase):
    def assert_sources(self, result, expected):
        self.assertIsInstance(result, LineageResult)
        actual = [(source.table, source.column) for source in result.sources]
        self.assertEqual(expected, actual)


class AliasedColumnTests(LineageTestCase):
    def test_alias_and_expression(self):
        orders = Table("orders")
        query = Query.from_(orders).select((orders.amount - orders.discount).as_("net"))

        result = column_lineage(query, "net")

        self.assert_sources(result, [("orders", "amount"), ("orders", "discount")])
        self.assertEqual("expression", result.tree.kind)
        self.assertFalse(result.truncated)

    def test_unknown_output_is_marked(self):
        orders = Table("orders")
        result = Query.from_(orders).select(orders.amount).lineage("missing")

        self.assertTrue(result.unknown)
        self.assertEqual("unresolved_column", result.sources[0].reason)
        self.assertTrue(result.sources[0].unknown)

    def test_unsupported_node_raises(self):
        with self.assertRaises(UnsupportedQueryError):
            column_lineage(object(), "x")


class CteTests(LineageTestCase):
    def test_cte_aliases_are_followed_to_base_tables(self):
        rates = Table("rates")
        prices = Table("prices")
        priced = (
            Query.from_(prices)
            .join(rates)
            .on(prices.rate_id == rates.id)
            .select(
                prices.amount,
                rates.tax_rate.as_("tax"),
                rates.discount.as_("discount_rate"),
            )
        )
        p = AliasedQuery("priced")
        final = (Field("amount", table=p) * (1 - Field("tax", table=p)) * Field("discount_rate", table=p)).as_(
            "final_total"
        )
        query = Query.with_(priced, "priced").from_(p).select(final)

        result = query.lineage("final_total")

        self.assert_sources(result, [("prices", "amount"), ("rates", "tax_rate"), ("rates", "discount")])
        self.assertEqual(["priced"], result.sources[0].via)

    def test_depth_limit_marks_unknown_source(self):
        base = Table("base")
        inner = Query.from_(base).select(base.value.as_("v"))
        middle = Query.from_(AliasedQuery("inner")).select(Field("v", table=AliasedQuery("inner")).as_("v2"))
        outer = (
            Query.with_(inner, "inner")
            .with_(middle, "middle")
            .from_(AliasedQuery("middle"))
            .select(Field("v2", table=AliasedQuery("middle")).as_("result"))
        )

        result = outer.lineage("result", max_depth=1)

        self.assertTrue(result.truncated)
        self.assertTrue(result.depth_limited)
        self.assertEqual("max_depth", result.unknown_sources[0].reason)
        self.assertEqual("inner", result.unknown_sources[0].table)

    def test_recursive_reference_is_reported(self):
        recursive = AliasedQuery("looping")
        cte = Query.from_(recursive).select(Field("value", table=recursive).as_("value"))
        query = (
            Query.with_(cte, "looping")
            .from_(AliasedQuery("looping"))
            .select(Field("value", table=AliasedQuery("looping")).as_("value"))
        )

        result = query.lineage("value", max_depth=10)

        self.assertTrue(result.unknown)
        self.assertEqual("recursive_cte", result.unknown_sources[0].reason)


class WindowTests(LineageTestCase):
    def test_window_partition_and_order_are_traversed(self):
        employees = Table("employees")
        ranked = Rank().over(employees.department).orderby(employees.salary).as_("rank")
        query = Query.from_(employees).select(employees.id, ranked)

        result = query.lineage("rank")

        self.assertEqual("window", result.tree.kind)
        self.assertEqual("window_partition", result.sources[0].role)
        self.assertEqual("window_order", result.sources[1].role)
        self.assert_sources(result, [("employees", "department"), ("employees", "salary")])


class AggregateAndOrderTests(LineageTestCase):
    def test_same_named_columns_from_two_tables(self):
        left = Table("left_items")
        right = Table("right_items")
        query = (
            Query.from_(left)
            .join(right)
            .on(left.id == right.id)
            .select(Sum(left.amount).as_("left_total"), Sum(right.amount).as_("right_total"))
            .orderby(left.created_at)
        )

        result = query.lineage()

        self.assert_sources(
            result,
            [("left_items", "amount"), ("right_items", "amount")],
        )
        self.assertEqual(
            [("left_items", "created_at")],
            [(source.table, source.column) for source in result.order_by_sources],
        )
        self.assertEqual(
            [("left_items", "amount"), ("right_items", "amount")],
            [(source.table, source.column) for source in result.aggregate_sources],
        )
        self.assertEqual(
            [("left_items", "created_at")],
            [(source.table, source.column) for source in result.order_only_sources],
        )

    def test_duplicate_output_names_keep_both_sources(self):
        left = Table("left_items")
        right = Table("right_items")
        query = Query.from_(left).join(right).on(left.id == right.id).select(Sum(left.amount), Sum(right.amount))

        result = query.lineage("amount")

        self.assertTrue(result.ambiguous)
        self.assert_sources(result, [("left_items", "amount"), ("right_items", "amount")])


class ImmutabilityTests(unittest.TestCase):
    def test_trace_does_not_change_query_structure_or_sql(self):
        orders = Table("orders")
        subquery = Query.from_(orders).select(orders.amount, orders.created_at)
        query = Query.from_(subquery).select(subquery.amount.as_("total")).orderby(subquery.created_at)
        sql_before = str(query)
        selects_before = list(query._selects)
        orderbys_before = list(query._orderbys)

        ColumnLineage(query).trace("total")

        self.assertEqual(sql_before, str(query))
        self.assertEqual(selects_before, query._selects)
        self.assertEqual(orderbys_before, query._orderbys)


class SetOperationTests(LineageTestCase):
    def test_union_traces_both_sides(self):
        left = Table("left_items")
        right = Table("right_items")
        query = (
            Query.from_(left)
            .select(left.amount.as_("amount"))
            .union(Query.from_(right).select(right.amount.as_("amount")))
        )

        result = query.lineage("amount")

        self.assert_sources(result, [("left_items", "amount"), ("right_items", "amount")])


if __name__ == "__main__":
    unittest.main()
