"""验收测试：同一周期中已完成一项、错过一项、其余未到期。

断言最终状态查询能说明三笔各用什么读数：

- K-01（09:30）：正常窗口内完成，读数来自炉内读数设备 ``kiln_probe``；
- K-02（09:45）：停电导致两次自动重试，09:56 的重试投递越过 09:55 期限
  被 Huey 判过期；09:58 在补办窗口内由独立补办任务补取库存温度
  ``inventory_temperature``；
- K-03（10:10）：查询时刻 10:00 尚未到期，普通任务仍在 Huey 调度中，无读数。
"""

from __future__ import annotations

import json
import logging
import unittest
import datetime as dt

from kiln_sampling.model import ItemState
from kiln_sampling.model import ReadingSource
from kiln_sampling.scenario import T_1000
from kiln_sampling.scenario import build_scenario
from kiln_sampling.scenario import run_timeline
from kiln_sampling.service import KilnSamplingService
from kiln_sampling.clock import FakeClock
from kiln_sampling.devices import InventoryThermometer
from kiln_sampling.devices import KilnProbeDevice
from kiln_sampling.policy import BackfillWindowError
from kiln_sampling.runner import VirtualConsumer

# 压住 Huey 捕获任务异常时打印的 traceback 日志（与 huey 自带测试一致）。
logging.getLogger("huey").addHandler(logging.NullHandler())


class KilnCycleAcceptanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = build_scenario()
        cls.status = run_timeline(cls.scenario)

    def test_three_items_have_expected_states(self):
        by_id = {item.item_id: item for item in self.status.items}
        self.assertEqual(set(by_id), {"K-01", "K-02", "K-03"})

        self.assertEqual(by_id["K-01"].state, ItemState.COMPLETED.value)
        self.assertEqual(by_id["K-02"].state, ItemState.BACKFILLED.value)
        self.assertEqual(by_id["K-03"].state, ItemState.PENDING.value)

        self.assertEqual(self.status.counts["completed"], 1)
        self.assertEqual(self.status.counts["backfilled"], 1)
        self.assertEqual(self.status.counts["pending"], 1)

    def test_each_item_reading_source_is_explicit(self):
        rows = {row["item_id"]: row for row in self.status.reading_rows()}

        # 第一笔：按期完成，用炉内读数设备的主读数。
        self.assertEqual(rows["K-01"]["reading_source"],
                         ReadingSource.KILN_PROBE.value)
        self.assertEqual(rows["K-01"]["measurement_kind"], "primary")
        self.assertAlmostEqual(rows["K-01"]["value_c"], 1286.4, places=1)
        self.assertEqual(rows["K-01"]["observed_at"], "2026-12-07 09:30:00")

        # 第二笔：普通任务过期后补办，用库存温度这第二种测量。
        self.assertEqual(rows["K-02"]["reading_source"],
                         ReadingSource.INVENTORY_THERMOMETER.value)
        self.assertEqual(rows["K-02"]["measurement_kind"], "backfill")
        self.assertAlmostEqual(rows["K-02"]["value_c"], 1196.2, places=1)
        self.assertEqual(rows["K-02"]["observed_at"], "2026-12-07 09:58:00")

        # 第三笔：还没到期，没有任何读数。
        self.assertIsNone(rows["K-03"]["reading_source"])
        self.assertIsNone(rows["K-03"]["value_c"])
        self.assertIsNone(rows["K-03"]["observed_at"])

    def test_k02_retry_then_huey_expiry_then_backfill_coexist(self):
        k02 = self.scenario.service.get_item("K-02")

        # 任务体实际执行两次（09:45、09:47），都因停电失败并触发自动重试。
        self.assertEqual(k02.attempts, 2)
        self.assertEqual(k02.retry_signals, 2)
        self.assertIsNotNone(k02.expired_at)
        self.assertEqual(k02.expired_at, dt.datetime(2026, 12, 7, 9, 56))

        kinds = [event.kind for event in k02.events]
        self.assertIn("huey.retrying", kinds)
        self.assertEqual(kinds.count("huey.retrying"), 2)
        self.assertIn("huey.expired", kinds)
        self.assertIn("reading.backfill", kinds)
        self.assertIn("backfill.requested", kinds)

        # 过期的是同一个 Huey 任务 id；补办是独立的第二个 Huey 任务。
        self.assertTrue(k02.primary_task_id)
        self.assertTrue(k02.backfill_task_id)
        self.assertNotEqual(k02.primary_task_id, k02.backfill_task_id)

        # 停电期间主设备确实被调用并报错两次；库存传感器只在补办时调用一次。
        offline_calls = [call for call in self.scenario.probe.read_calls
                          if call[2] is False]
        self.assertEqual(len(offline_calls), 2)
        self.assertEqual(len(self.scenario.inventory.read_calls), 1)
        self.assertEqual(self.scenario.inventory.read_calls[0][0], "K-02")

    def test_huey_queue_state_matches_cycle(self):
        huey_info = self.status.huey
        # K-03 的普通任务仍在调度队列（eta=10:10），ready 队列为空。
        self.assertEqual(huey_info["pending_count"], 0)
        self.assertEqual(huey_info["scheduled_count"], 1)
        scheduled_etas = huey_info["scheduled_task_etas"]
        self.assertIn(self.scenario.service.get_item("K-03").primary_task_id,
                     scheduled_etas)
        self.assertEqual(
            scheduled_etas[
                self.scenario.service.get_item("K-03").primary_task_id],
            "2026-12-07 10:10:00")

        k03_status = self.status.items[2]
        self.assertEqual(k03_status.primary_location,
                         "schedule(eta=2026-12-07 10:10:00)")
        self.assertIsNone(k03_status.reading)

    def test_status_payload_is_json_serializable_and_table_names_readings(self):
        payload = self.status.to_dict()
        encoded = json.dumps(payload, ensure_ascii=False)
        self.assertIn("inventory_temperature", encoded)
        self.assertIn("kiln_probe", encoded)

        table = self.status.render_reading_table()
        self.assertIn("K-01", table)
        self.assertIn("K-02", table)
        self.assertIn("K-03", table)
        self.assertIn("kiln_probe", table)
        self.assertIn("inventory_temperature", table)
        self.assertIn("1286.4", table)
        self.assertIn("1196.2", table)
        # 便于人工验收：把三笔读数对照打到测试输出。
        print("\n" + table)

    def test_k01_event_chain_shows_primary_completion(self):
        k01 = self.scenario.service.get_item("K-01")
        kinds = [event.kind for event in k01.events]
        self.assertIn("huey.executing", kinds)
        self.assertIn("reading.primary", kinds)
        self.assertIn("huey.complete", kinds)
        self.assertEqual(k01.measurements[0].source,
                         ReadingSource.KILN_PROBE)


class BackfillRejectionTest(unittest.TestCase):
    def _build_closed_cycle_service(self):
        clock = FakeClock(T_1000)
        service = KilnSamplingService(
            cycle_id="kiln-cycle-closed", clock=clock,
            probe=KilnProbeDevice(readings={"K-04": 1300.0}),
            inventory=InventoryThermometer(readings={"K-04": 1200.0}))
        # 09:00 计划，09:10 期限，09:30 补办截止；查询时已是 10:00。
        service.add_plan_item("K-04", "窑尾四号", dt.datetime(2026, 12, 7, 9, 0))
        return service, clock

    def test_request_backfill_rejected_by_rule_before_enqueue(self):
        service, _ = self._build_closed_cycle_service()
        with self.assertRaises(BackfillWindowError):
            service.request_backfill("K-04", reason="太晚了")
        self.assertEqual(service.huey.pending_count(), 0)
        item = service.get_item("K-04")
        self.assertIsNone(item.backfill_task_id)

    def test_backfill_task_body_enforces_rule_when_window_closed(self):
        service, clock = self._build_closed_cycle_service()
        result = service.backfill_inventory("K-04", reason="绕过入口直接投递")
        consumer = VirtualConsumer(service.huey, clock)
        consumer.pump_ready(T_1000)

        item = service.get_item("K-04")
        self.assertEqual(item.state, ItemState.REJECTED)
        self.assertEqual(item.measurements, [])
        kinds = [event.kind for event in item.events]
        self.assertIn("backfill.rejected", kinds)
        # Huey 记录了最终失败结果（retries=0）。
        self.assertEqual(service.huey.result_count(), 1)
        self.assertEqual(item.backfill_task_id, result.id)

if __name__ == "__main__":
    unittest.main()
