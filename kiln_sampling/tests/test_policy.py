"""超窗补办规则的纯逻辑测试。"""

from __future__ import annotations

import datetime as dt
import unittest

from kiln_sampling.policy import BackfillWindowError
from kiln_sampling.policy import SamplingWindowPolicy
from kiln_sampling.policy import WindowPhase
from kiln_sampling.policy import WindowRule

T_SCHEDULED = dt.datetime(2026, 12, 7, 9, 45)
T_DEADLINE = dt.datetime(2026, 12, 7, 9, 55)       # +10 分钟
T_BACKFILL_CLOSE = dt.datetime(2026, 12, 7, 10, 15)  # +20 分钟宽限


class WindowPolicyTest(unittest.TestCase):
    def setUp(self):
        self.policy = SamplingWindowPolicy(WindowRule())

    def test_deadlines_are_explicit(self):
        deadline, backfill_deadline = self.policy.deadlines(T_SCHEDULED)
        self.assertEqual(deadline, T_DEADLINE)
        self.assertEqual(backfill_deadline, T_BACKFILL_CLOSE)

    def test_not_due_before_scheduled_time(self):
        decision = self.policy.evaluate(T_SCHEDULED, T_SCHEDULED - dt.timedelta(minutes=1))
        self.assertIs(decision.phase, WindowPhase.NOT_DUE)
        self.assertFalse(decision.allow_primary)
        self.assertFalse(decision.allow_backfill)
        self.assertIsNone(decision.required_source)

    def test_within_normal_window_uses_kiln_probe(self):
        for now in (T_SCHEDULED, T_SCHEDULED + dt.timedelta(minutes=5), T_DEADLINE):
            decision = self.policy.evaluate(T_SCHEDULED, now)
            self.assertIs(decision.phase, WindowPhase.WITHIN_WINDOW, now)
            self.assertTrue(decision.allow_primary)
            self.assertFalse(decision.allow_backfill)
            self.assertEqual(decision.required_source.value, "kiln_probe")

    def test_backfill_open_after_deadline_uses_inventory(self):
        for now in (T_DEADLINE + dt.timedelta(seconds=1),
                    T_SCHEDULED + dt.timedelta(minutes=20),
                    T_BACKFILL_CLOSE):  # 边界闭区间
            decision = self.policy.evaluate(T_SCHEDULED, now)
            self.assertIs(decision.phase, WindowPhase.BACKFILL_OPEN, now)
            self.assertFalse(decision.allow_primary)
            self.assertTrue(decision.allow_backfill)
            self.assertEqual(decision.required_source.value,
                             "inventory_temperature")

    def test_backfill_closed_after_grace(self):
        decision = self.policy.evaluate(
            T_SCHEDULED, T_BACKFILL_CLOSE + dt.timedelta(seconds=1))
        self.assertIs(decision.phase, WindowPhase.BACKFILL_CLOSED)
        self.assertFalse(decision.allow_primary)
        self.assertFalse(decision.allow_backfill)
        with self.assertRaises(BackfillWindowError):
            self.policy.require_backfill(
                _FakeItem(T_SCHEDULED, T_DEADLINE, T_BACKFILL_CLOSE),
                T_BACKFILL_CLOSE + dt.timedelta(minutes=1))

    def test_custom_windows(self):
        policy = SamplingWindowPolicy(WindowRule(
            normal_window_seconds=60, backfill_grace_seconds=60))
        deadline, close = policy.deadlines(T_SCHEDULED)
        self.assertEqual(deadline, T_SCHEDULED + dt.timedelta(seconds=60))
        self.assertEqual(close, T_SCHEDULED + dt.timedelta(seconds=120))
        decision = policy.evaluate(T_SCHEDULED, T_SCHEDULED + dt.timedelta(seconds=90))
        self.assertIs(decision.phase, WindowPhase.BACKFILL_OPEN)


class _FakeItem:
    """require_backfill 只访问 scheduled_at。"""

    def __init__(self, scheduled_at, deadline, backfill_deadline):
        self.item_id = "K-X"
        self.scheduled_at = scheduled_at
        self.deadline = deadline
        self.backfill_deadline = backfill_deadline


if __name__ == "__main__":
    unittest.main()
