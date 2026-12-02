#!/usr/bin/env python
"""Build the bundled course-export event fixture from real Huey signals.

This script drives a huey.api.MemoryHuey instance through the exact
course-export incidents described in the task brief and records the real
signal emissions. It then renders canonical text lines (the same format
written by huey.event_report.TextEventRecorder) and splits them into several
consumer log files. Two records are deliberately dropped to reproduce the
on-call data conditions:

* export-course-geo-006: its initial enqueued line (api node) is not
  collected, while execution and complete are present -- the business
  succeeds and the report must name the missing start signal;
* export-course-art-007: its structured complete line is missing, but the
  consumer's raw success log line (executed in 0.041s) remains -- the report
  must mark the owed terminal signal without judging the task as failed;
* lines inside every file are deterministically shuffled so the reader has
  to assemble partially out-of-order events.

Run::

    .venv/bin/python examples/event_report/build_fixtures.py

The generated logs land in examples/event_report/events/.
"""

from __future__ import annotations

import datetime as _dt
import logging
import random
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

logging.getLogger("huey").addHandler(logging.NullHandler())
logging.getLogger("huey").setLevel(logging.CRITICAL)

from huey.api import MemoryHuey  # noqa: E402
from huey import signals as S  # noqa: E402
from huey.event_report import TextEventRecorder  # noqa: E402


OUT_DIR = Path(__file__).resolve().parent / "events"
SEED = 20261203
BASE_TS = _dt.datetime(2026, 12, 3, 9, 0, 0, tzinfo=_dt.timezone.utc)
TICK_MS = 220

API_NODE = "api-node-1"
CONSUMERS = ["consumer-a", "consumer-b", "consumer-c"]


class ExportRenderError(RuntimeError):
    pass


class Clock:
    def __init__(self, base: _dt.datetime, tick_ms: int) -> None:
        self.base = base
        self.tick_ms = tick_ms
        self.ticks = 0

    def now(self) -> _dt.datetime:
        moment = self.base + _dt.timedelta(
            milliseconds=self.ticks * self.tick_ms)
        self.ticks += 1
        return moment


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    huey = MemoryHuey(name="course_export")
    clock = Clock(BASE_TS, TICK_MS)
    renderer = TextEventRecorder(consumer="consumer-a", queue="course_export")

    records: List[Dict[str, Any]] = []
    source_state = {"name": API_NODE}

    def receiver(signal: str, task: Any, *args: Any) -> None:
        records.append({
            "signal": signal,
            "task": task,
            "args": args,
            "ts": clock.now(),
            "source": source_state["name"],
        })

    huey.signal()(receiver)

    def job(fn, retries=0, retry_delay=0):
        fn.__module__ = "course_export.jobs"
        return huey.task(retries=retries, retry_delay=retry_delay)(fn)

    # 001: healthy first-try export.
    def export_math():
        return {"course": "math", "rows": 1200}
    job_math = job(export_math)

    # 002: two transient render failures, then success across consumers.
    physics_state = {"calls": 0}

    def export_physics():
        physics_state["calls"] += 1
        if physics_state["calls"] < 3:
            raise ExportRenderError("upstream render service returned 503")
        return {"course": "physics", "rows": 3400}
    job_physics = job(export_physics, retries=2)

    # 003: every attempt fails; retries exhausted (no retrying on last error).
    chem_state = {"calls": 0}

    def export_chemistry():
        chem_state["calls"] += 1
        raise ExportRenderError("course asset bundle missing: chem-lab.zip")
    job_chem = job(export_chemistry, retries=2)

    # 004: first failure schedules a delayed retry; snapshot ends at scheduled.
    bio_state = {"calls": 0}

    def export_biology():
        bio_state["calls"] += 1
        raise ExportRenderError("object storage timeout after 30s")
    job_bio = job(export_biology, retries=2, retry_delay=300)

    # 005: revoked once before execution.
    def export_history():
        return {"course": "history", "rows": 800}
    job_history = job(export_history)
    job_history.revoke(revoke_once=True)

    # 006: success, but the api-node enqueued line is dropped later.
    def export_geography():
        return {"course": "geography", "rows": 950}
    job_geo = job(export_geography)

    # 007: success, but the structured complete line is dropped later; the
    # consumer's raw success log line is kept instead.
    def export_art():
        return {"course": "art", "rows": 2100}
    job_art = job(export_art)

    # 008: consumer crash / event gap right after executing.
    def export_music():
        return {"course": "music", "rows": 640}
    job_music = job(export_music)

    # 009: one failure then success; its lines are shuffled hardest.
    eng_state = {"calls": 0}

    def export_english():
        eng_state["calls"] += 1
        if eng_state["calls"] < 2:
            raise ExportRenderError("pdf worker pool busy")
        return {"course": "english", "rows": 1750}
    job_eng = job(export_english, retries=1)

    def enqueue(wrapper, task_id: str) -> None:
        source_state["name"] = API_NODE
        wrapper(id=task_id)

    def drain(consumer_offset: int = 0) -> int:
        """Execute queued tasks until the queue is empty; tag each attempt."""
        attempt = 0
        while True:
            task = huey.dequeue()
            if task is None:
                return attempt
            source_state["name"] = CONSUMERS[
                (consumer_offset + attempt) % len(CONSUMERS)]
            attempt += 1
            huey.execute(task)

    enqueue(job_math, "export-course-math-001")
    drain(consumer_offset=0)  # consumer-a

    enqueue(job_physics, "export-course-physics-002")
    drain(consumer_offset=0)  # a -> b -> c across retries

    enqueue(job_chem, "export-course-chemistry-003")
    drain(consumer_offset=0)  # three failed attempts, then queue empty

    enqueue(job_bio, "export-course-biology-004")
    drain(consumer_offset=0)  # first failure -> scheduled retry (delay)

    enqueue(job_history, "export-course-history-005")
    drain(consumer_offset=0)  # revoked, no executing

    enqueue(job_geo, "export-course-geography-006")
    drain(consumer_offset=2)  # consumer-c

    enqueue(job_art, "export-course-art-007")
    drain(consumer_offset=2)  # consumer-c

    enqueue(job_music, "export-course-music-008")
    music_task = huey.dequeue()
    source_state["name"] = "consumer-c"
    huey._emit(S.SIGNAL_EXECUTING, music_task)  # crash before any end signal

    enqueue(job_eng, "export-course-english-009")
    drain(consumer_offset=0)  # consumer-a failure -> consumer-b success

    # ---- Render records into per-source line buckets ----------------------
    buckets: Dict[str, List[str]] = {
        API_NODE: [], **{c: [] for c in CONSUMERS}}
    art_complete_ts = None

    for rec in records:
        task_id = str(getattr(rec["task"], "id", ""))
        if task_id == "export-course-art-007" and \
                rec["signal"] == S.SIGNAL_COMPLETE:
            art_complete_ts = rec["ts"]
            continue  # Deliberately omit the structured complete record.
        if task_id == "export-course-geography-006" and \
                rec["signal"] == S.SIGNAL_ENQUEUED and \
                rec["source"] == API_NODE:
            continue  # Deliberately omit the api-node start record.
        line = renderer.format_line(
            rec["signal"], rec["task"], *rec["args"],
            timestamp=rec["ts"], consumer=rec["source"])
        buckets.setdefault(rec["source"], []).append(line)

    # Raw Huey consumer success log for task 007: the structured complete
    # was dropped, but the worker logger still recorded the success.
    if art_complete_ts is not None:
        raw_ts = art_complete_ts + _dt.timedelta(milliseconds=40)
        buckets["consumer-c"].append(
            "%s [INFO] huey course_export.jobs.export_art: "
            "export-course-art-007 executed in 0.041s"
            % raw_ts.isoformat(timespec="milliseconds"))

    # Realistic consumer noise / non-signal lines.
    buckets["consumer-a"].extend([
        "%s [INFO] huey.consumer: Huey consumer started with 4 workers, "
        "PID 8123 at 2026-12-03 09:00:00"
        % BASE_TS.isoformat(timespec="seconds"),
        "%s [WARNING] huey.consumer: Worker 2 died, restarting."
        % (BASE_TS + _dt.timedelta(seconds=2)).isoformat(timespec="seconds"),
    ])
    buckets["consumer-b"].extend([
        "Traceback (most recent call last):",
        '  File "/srv/course_export/jobs.py", line 77, in export_chemistry',
        "course_export.errors.RenderError: course asset bundle missing",
    ])
    buckets["consumer-c"].append(
        "%s [INFO] huey.consumer: Scheduler runs every 1 second(s)."
        % (BASE_TS + _dt.timedelta(seconds=5)).isoformat(timespec="seconds"))

    # Header comments are ignored by the parser.
    buckets[API_NODE].insert(0, "# api-node-1 course_export producer events")
    for consumer in CONSUMERS:
        buckets[consumer].insert(
            0, "# %s course_export consumer signal export" % consumer)

    rng = random.Random(SEED)
    written = []
    for source, lines in buckets.items():
        rng.shuffle(lines)  # Partial out-of-order collection.
        path = OUT_DIR / ("%s.log" % source)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append((path.name, len(lines)))

    print("wrote fixture files to %s" % OUT_DIR)
    for name, count in sorted(written):
        print("  %-18s %d lines" % (name, count))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
