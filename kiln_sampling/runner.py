"""确定性虚拟时钟驱动器。

真实 Huey Consumer 有两个循环：Scheduler 调用 ``huey.read_schedule(now)``
把到期任务重新入队，Worker 调用 ``huey.dequeue()`` + ``huey.execute(task)``。
:class:`VirtualConsumer` 用受控时间戳复刻这两步，使整个采样周期可以在
测试中按分钟级虚拟时间推进，而无需真实睡眠或启动线程。
"""

from __future__ import annotations

import datetime as dt

from huey.api import MemoryHuey

from kiln_sampling.clock import Clock


class VirtualClockHuey(MemoryHuey):
    """让 Huey 内部时间戳（如重试 eta）也使用注入的确定性时钟。

    驱动器在每次执行时仍显式传入 timestamp；覆盖 _get_timestamp 是为了
    让 _requeue_task 计算的重试 ETA 同样落在虚拟时间线上，避免事件日志
    里混入真实墙钟时间。
    """

    def __init__(self, *args, clock: Clock | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._kiln_clock = clock

    def _get_timestamp(self):
        if self._kiln_clock is not None:
            return self._kiln_clock.now()
        return super()._get_timestamp()


class VirtualConsumer:
    def __init__(self, huey, clock: Clock):
        self.huey = huey
        self.clock = clock

    def pump_schedule(self, timestamp: dt.datetime | None = None) -> list:
        """把到期的调度任务转回 ready 队列（对应 Consumer Scheduler）。"""
        ts = timestamp or self.clock.now()
        due_tasks = self.huey.read_schedule(ts)
        for task in due_tasks:
            self.huey.enqueue(task)
        return due_tasks

    def pump_ready(self, timestamp: dt.datetime | None = None) -> list:
        """执行当前 ready 队列中的全部任务（对应 Consumer Worker）。"""
        ts = timestamp or self.clock.now()
        executed = []
        while True:
            task = self.huey.dequeue()
            if task is None:
                break
            executed.append(task)
            self.huey.execute(task, timestamp=ts)
        return executed

    def pump(self, timestamp: dt.datetime | None = None) -> dict[str, list]:
        """先搬运到期调度任务，再执行 ready 队列。"""
        ts = timestamp or self.clock.now()
        due = self.pump_schedule(ts)
        executed = self.pump_ready(ts)
        return {"scheduled_due": due, "executed": executed}
