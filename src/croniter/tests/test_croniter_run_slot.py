import unittest
from datetime import date, datetime
from zoneinfo import ZoneInfo

from croniter import RunSlotResolver, croniter
from croniter.tests import base


class RunSlotResolverTest(base.TestCase):
    def setUp(self):
        self.tz = ZoneInfo("America/New_York")
        self.start = datetime(2025, 11, 1, 23, 30, tzinfo=self.tz)
        self.global_params = {0: "g0", 3: "g1", 7: "g2"}
        self.daily_params = {1: "d0", 2: "d1", 5: "d2"}
        self.resolver = RunSlotResolver(
            "0 * * * *",
            self.global_params,
            self.daily_params,
            start_time=self.start,
        )

    def test_resolves_two_segment_tables_in_actual_order(self):
        slot = self.resolver.get_slot(datetime(2025, 11, 2, 0, 0, tzinfo=self.tz))
        self.assertEqual(slot.task_number, 0)
        self.assertEqual(slot.daily_task_number, 1)
        self.assertEqual(slot.params, "g0")
        self.assertIsNone(slot.transition_source)

        slot = self.resolver.get_slot(datetime(2025, 11, 2, 1, 0, fold=0, tzinfo=self.tz))
        self.assertEqual(slot.task_number, 1)
        self.assertEqual(slot.daily_task_number, 2)
        self.assertEqual(slot.params, "d1")
        self.assertEqual(slot.transition_source, "daily")

        slot = self.resolver.get_slot(datetime(2025, 11, 2, 2, 0, tzinfo=self.tz))
        self.assertEqual(slot.task_number, 3)
        self.assertEqual(slot.daily_task_number, 4)
        self.assertEqual(slot.params, "g1")
        self.assertEqual(slot.transition_source, "global")

        slot = self.resolver.get_slot(datetime(2025, 11, 2, 3, 0, tzinfo=self.tz))
        self.assertEqual(slot.task_number, 4)
        self.assertEqual(slot.daily_task_number, 5)
        self.assertEqual(slot.transition_source, "daily")
        self.assertEqual(slot.params, "d2")
        daily_priority = self.resolver.get_slot(
            datetime(2025, 11, 2, 4, 0, tzinfo=self.tz), priority="daily"
        )
        self.assertIsNone(daily_priority.transition_source)
        self.assertEqual(daily_priority.params, "d2")
        global_priority = self.resolver.get_slot(
            datetime(2025, 11, 2, 4, 0, tzinfo=self.tz), priority="global"
        )
        self.assertEqual(global_priority.task_number, daily_priority.task_number)
        self.assertEqual(global_priority.daily_task_number, daily_priority.daily_task_number)
        self.assertEqual(global_priority.run_time, daily_priority.run_time)
        self.assertEqual(global_priority.params, "d2")
        ordinary_global = self.resolver.get_slot(
            datetime(2025, 11, 2, 2, 0, tzinfo=self.tz), priority="global"
        )
        self.assertEqual(ordinary_global.params, "g1")

    def test_aware_start_time_rejects_naive_query(self):
        resolver = RunSlotResolver(
            "0 * * * *",
            {0: "global"},
            {1: "daily"},
            start_time=datetime(2025, 11, 1, 23, tzinfo=self.tz),
        )
        with self.assertRaises(TypeError):
            resolver.get_slot(datetime(2025, 11, 2, 2, 0))

        slot = resolver.get_slot(datetime(2025, 11, 2, 0, 0, tzinfo=self.tz))
        self.assertEqual(slot.run_time, datetime(2025, 11, 2, 0, 0, tzinfo=self.tz))
        self.assertEqual(slot.task_number, 0)
        self.assertEqual(slot.daily_task_number, 1)

    def test_nonexistent_wall_clock_does_not_match_current_occurrence(self):
        with self.assertRaises(LookupError):
            self.resolver.get_slot(datetime(2025, 11, 2, 2, 7, tzinfo=self.tz))

    def test_reverse_lookup_returns_stable_task_numbers_after_mapping_change(self):
        slot = self.resolver.get_slot_for_task_number(3)
        self.assertEqual(slot.run_time, datetime(2025, 11, 2, 2, 0, tzinfo=self.tz))
        self.assertEqual(slot.task_number, 3)
        self.assertEqual(slot.daily_task_number, 4)
        self.assertEqual(slot.params, "g1")
        self.assertEqual(slot.transition_source, "global")

        slot = self.resolver.get_slot_for_daily_occurrence(date(2025, 11, 2), 4)
        self.assertEqual(slot.task_number, 3)
        self.assertEqual(slot.run_time, datetime(2025, 11, 2, 2, 0, tzinfo=self.tz))

        changed = RunSlotResolver(
            "0 * * * *",
            {0: "new-g0", 3: "new-g1"},
            self.daily_params,
            start_time=self.start,
        )
        changed_slot = changed.get_slot_for_task_number(3)
        self.assertEqual(changed_slot.run_time, slot.run_time)
        self.assertEqual(changed_slot.task_number, slot.task_number)
        self.assertEqual(changed_slot.daily_task_number, slot.daily_task_number)
        self.assertEqual(changed_slot.global_params, "new-g1")

    def test_dst_repeated_wall_clock_supports_early_and_late_selection(self):
        early = self.resolver.get_slot(
            datetime(2025, 11, 2, 1, 0, tzinfo=self.tz),
            duplicate_occurrence="earliest",
        )
        late = self.resolver.get_slot(
            datetime(2025, 11, 2, 1, 0, tzinfo=self.tz),
            duplicate_occurrence="latest",
        )

        self.assertEqual(early.run_time.isoformat(), "2025-11-02T01:00:00-04:00")
        self.assertEqual(late.run_time.isoformat(), "2025-11-02T01:00:00-05:00")
        self.assertEqual(early.task_number, 1)
        self.assertEqual(late.task_number, 2)
        self.assertEqual(early.daily_task_number, 2)
        self.assertEqual(late.daily_task_number, 3)
        self.assertEqual(early.params, "d1")
        self.assertEqual(late.params, "d1")

        first_fold = self.resolver.get_slot(datetime(2025, 11, 2, 1, 0, fold=0, tzinfo=self.tz))
        second_fold = self.resolver.get_slot(
            datetime(2025, 11, 2, 1, 0, fold=1, tzinfo=self.tz)
        )
        self.assertEqual(first_fold.run_time, early.run_time)
        self.assertEqual(second_fold.run_time, late.run_time)

    def test_dst_neighbors_and_priority_at_simultaneous_transition(self):
        collision_resolver = RunSlotResolver(
            "0 * * * *",
            {0: "g0", 2: "g1"},
            {1: "d0", 3: "d1"},
            start_time=self.start,
        )
        early = datetime(2025, 11, 2, 1, 0, fold=0, tzinfo=self.tz)
        late = datetime(2025, 11, 2, 1, 0, fold=1, tzinfo=self.tz)
        previous, current, following = collision_resolver.get_neighbors(late)

        self.assertEqual(previous.run_time, early)
        self.assertEqual(current.run_time, late)
        self.assertEqual(following.run_time, datetime(2025, 11, 2, 2, 0, tzinfo=self.tz))
        self.assertEqual(previous.task_number, 1)
        self.assertEqual(current.task_number, 2)
        self.assertEqual(following.task_number, 3)
        self.assertEqual(current.transition_source, "global")
        self.assertEqual(current.params, "g1")

        daily = collision_resolver.get_slot(late, priority="daily")
        self.assertEqual(daily.task_number, current.task_number)
        self.assertEqual(daily.daily_task_number, current.daily_task_number)
        self.assertEqual(daily.run_time, current.run_time)
        self.assertEqual(daily.transition_source, "daily")
        self.assertEqual(daily.params, "d1")

    def test_direction_and_croniter_convenience_entry_point(self):
        previous = self.resolver.get_previous(datetime(2025, 11, 2, 3, 0, tzinfo=self.tz))
        following = self.resolver.get_next(datetime(2025, 11, 2, 1, 0, fold=1, tzinfo=self.tz))
        self.assertEqual(previous.run_time, datetime(2025, 11, 2, 2, 0, tzinfo=self.tz))
        self.assertEqual(following.run_time, datetime(2025, 11, 2, 2, 0, tzinfo=self.tz))

        iterator = croniter("0 * * * *", self.start)
        slot = iterator.get_run_slot(
            datetime(2025, 11, 2, 1, 0, tzinfo=self.tz),
            self.global_params,
            self.daily_params,
            duplicate_occurrence="latest",
        )
        self.assertEqual(slot.run_time, datetime(2025, 11, 2, 1, 0, fold=1, tzinfo=self.tz))
        self.assertEqual(slot.task_number, 2)

        class_slot = croniter.get_run_slot_for_task_number(
            "0 * * * *",
            1,
            self.global_params,
            self.daily_params,
            start_time=self.start,
        )
        self.assertEqual(class_slot.run_time, datetime(2025, 11, 2, 1, 0, fold=0, tzinfo=self.tz))


if __name__ == "__main__":
    unittest.main()
