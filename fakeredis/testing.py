"""Public testing helpers for fakeredis.

The :class:`~fakeredis._stage.ResponseStageFixture` is intentionally test-only: it gives deterministic boundaries
for simulating a Redis server that accepted part of a pipelined batch while the caller is still waiting for the
remaining replies.
"""

from __future__ import annotations

from fakeredis._stage import (
    PipelineStageFixture,
    ResponseStageController,
    ResponseStageFixture,
    StageBoundary,
    StageCommandRecord,
    StageGate,
    StagePause,
    StageResponseRecord,
    StageSnapshot,
    StageFixture,
)

__all__ = [
    "PipelineStageFixture",
    "ResponseStageController",
    "ResponseStageFixture",
    "StageBoundary",
    "StageCommandRecord",
    "StageGate",
    "StagePause",
    "StageResponseRecord",
    "StageSnapshot",
    "StageFixture",
]
