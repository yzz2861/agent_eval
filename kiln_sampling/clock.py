"""时钟抽象。

Huey 在 ``utc=False`` 时使用本机 naive 时间；测试中通过 :class:`FakeClock`
与显式的 ``huey.execute(task, timestamp=...)`` 把整个采样周期压缩到确定的
虚拟时间线上，避免真实睡眠与机器时钟干扰。
"""

from __future__ import annotations

import datetime as dt
from typing import Protocol


class Clock(Protocol):
    """返回当前业务时间（naive local time，与 ``MemoryHuey(utc=False)`` 一致）。"""

    def now(self) -> dt.datetime:
        ...


class SystemClock:
    """真实系统时钟。"""

    def now(self) -> dt.datetime:
        return dt.datetime.now()


class FakeClock:
    """可手动推进的确定性时钟。"""

    def __init__(self, start: dt.datetime):
        self._now = start

    def now(self) -> dt.datetime:
        return self._now

    @property
    def current(self) -> dt.datetime:
        return self._now

    def set(self, value: dt.datetime) -> dt.datetime:
        self._now = value
        return self._now

    def advance(self, delta: dt.timedelta) -> dt.datetime:
        self._now = self._now + delta
        return self._now
