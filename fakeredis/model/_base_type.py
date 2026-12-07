from __future__ import annotations

import functools
from typing import Any


class BaseModel:
    _model_type: bytes
    # The command's timestamp in milliseconds, set when the key is fetched. Models that expire their own elements use
    # it so they follow the database's logical clock (the one key-level expiry uses) rather than the wall clock.
    _now_ms: int | None = None

    @classmethod
    def model_type(cls) -> bytes:
        return cls._model_type

    def set_now_ms(self, now_ms: int | None) -> None:
        self._now_ms = now_ms


@functools.total_ordering
class BeforeAny:
    def __gt__(self, other: Any) -> bool:
        return False

    def __eq__(self, other: object) -> bool:
        return isinstance(other, BeforeAny)

    def __hash__(self) -> int:
        return 1


@functools.total_ordering
class AfterAny:
    def __lt__(self, other: Any) -> bool:
        return False

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AfterAny)

    def __hash__(self) -> int:
        return 1
