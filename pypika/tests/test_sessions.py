import sqlite3
import unittest

from pypika import AliasedQuery, Order, Query, Table
from pypika import functions as fn
from pypika.sessions import previous_event_at, session_start_sum
from pypika.terms import CustomFunction, ValueWrapper


class SessionExpressionTests(unittest.TestCase):
    table = Table("sensor_events")
    julianday = CustomFunction("julianday", ["date"])

    def test_previous_event_at_uses_caller_window(self):
        expression = previous_event_at(
            self.table.occurred_at,
            partition_by=[self.table.device_id],
            order_by=[self.table.occurred_at, self.table.event_id],
        ).as_("previous_occurred_at")

        query = Query.from_(self.table).select(expression)

        self.assertEqual(
            'SELECT LAG("occurred_at") OVER(PARTITION BY "device_id" ORDER BY "occurred_at","event_id") '
            '"previous_occurred_at" FROM "sensor_events"',
            str(query),
        )

    def test_session_start_sum_uses_caller_gap_boundary_and_window(self):
        lagged = Table("lagged_events")
        gap = (self.julianday(lagged.occurred_at) - self.julianday(lagged.previous_occurred_at)) > ValueWrapper(
            60.0
        ) / ValueWrapper(86400.0)
        expression = session_start_sum(
            gap,
            partition_by=[lagged.device_id],
            order_by=[(lagged.occurred_at, Order.asc), (lagged.event_id, Order.asc)],
        ).as_("session_id")

        query = Query.from_(lagged).select(expression)

        self.assertEqual(
            'SELECT SUM(CASE WHEN julianday("occurred_at")-julianday("previous_occurred_at")>60.0/86400.0 '
            'THEN 1 ELSE 0 END) OVER(PARTITION BY "device_id" ORDER BY "occurred_at" ASC,"event_id" ASC) '
            '"session_id" FROM "lagged_events"',
            str(query),
        )

    def test_session_start_sum_rejects_non_criterion_gap(self):
        with self.assertRaises(TypeError):
            session_start_sum(
                self.table.occurred_at,
                partition_by=[self.table.device_id],
                order_by=[self.table.occurred_at],
            )

    def test_previous_event_at_requires_ordering(self):
        with self.assertRaises(ValueError):
            previous_event_at(self.table.occurred_at, order_by=[])

    def test_session_start_sum_requires_ordering(self):
        with self.assertRaises(ValueError):
            session_start_sum(
                self.table.occurred_at.isnull(),
                partition_by=[self.table.device_id],
                order_by=[],
            )

    def test_sqlite_partitions_events_into_sessions(self):
        events = Table("sensor_events")
        previous_at = previous_event_at(
            events.occurred_at,
            partition_by=[events.device_id],
            order_by=[events.occurred_at, events.event_id],
        ).as_("previous_occurred_at")
        lagged_query = Query.from_(events).select(events.star, previous_at)

        lagged = Table("lagged_events")
        gap = lagged.previous_occurred_at.isnull() | (
            (self.julianday(lagged.occurred_at) - self.julianday(lagged.previous_occurred_at))
            > ValueWrapper(60.0) / ValueWrapper(86400.0)
        )
        session_id = session_start_sum(
            gap,
            partition_by=[lagged.device_id],
            order_by=[lagged.occurred_at, lagged.event_id],
        ).as_("session_id")
        marked_query = Query.from_(lagged).select(lagged.star, session_id)

        marked = AliasedQuery("marked_events")
        summary_query = (
            Query.with_(lagged_query, "lagged_events")
            .with_(marked_query, "marked_events")
            .from_(marked)
            .select(
                marked.device_id,
                fn.Min(marked.occurred_at).as_("started_at"),
                fn.Max(marked.occurred_at).as_("ended_at"),
                fn.Count(marked.event_id).as_("event_count"),
            )
            .groupby(marked.device_id, marked.session_id)
            .orderby(marked.device_id, fn.Min(marked.occurred_at))
        )

        connection = sqlite3.connect(":memory:")
        try:
            connection.execute(
                "CREATE TABLE sensor_events (device_id TEXT, occurred_at TEXT, event_id INTEGER, switch_state INTEGER)"
            )
            connection.executemany(
                "INSERT INTO sensor_events VALUES (?, ?, ?, ?)",
                [
                    ("sensor-a", "2026-01-01T00:00:00", 1, 1),
                    ("sensor-a", "2026-01-01T00:00:30", 2, 0),
                    ("sensor-a", "2026-01-01T00:01:00", 3, 1),
                    ("sensor-a", "2026-01-01T00:02:01", 4, 0),
                    ("sensor-b", "2026-01-01T00:00:00", 5, 1),
                    ("sensor-b", "2026-01-01T00:00:00", 6, 0),
                    ("sensor-b", "2026-01-01T00:01:00", 7, 1),
                ],
            )
            rows = connection.execute(str(summary_query)).fetchall()
        finally:
            connection.close()

        self.assertEqual(
            [
                ("sensor-a", "2026-01-01T00:00:00", "2026-01-01T00:01:00", 3),
                ("sensor-a", "2026-01-01T00:02:01", "2026-01-01T00:02:01", 1),
                ("sensor-b", "2026-01-01T00:00:00", "2026-01-01T00:01:00", 3),
            ],
            rows,
        )
