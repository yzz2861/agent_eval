"""Local event assembly and reporting for Huey consumer signal records.

When a course export goes wrong, the on-call desk ends up with loose text
event lines produced by several consumers. Every line describes a real Huey
signal (see huey.signals) and may carry the queue source, the consumer that
emitted it and the execution attempt number. This module turns those lines
into assembled per-task timelines and a triage table that answers the two
recurring questions:

* which task entries can still be auto-retried (retry_pending);
* which entries have no further follow-up (completed, retries exhausted,
  revoked, expired, cancelled or interrupted).

The reader is tolerant:

* lines may be key=value records (the canonical format), JSON objects or
  key: value pairs;
* timestamps may be ISO-8601 (with Z/offset), YYYY-MM-DD HH:MM:SS or
  epoch seconds/milliseconds;
* input may be partially out of order -- events are sorted by timestamp and
  the lifecycle is rebuilt with a small state machine instead of trusting
  file order;
* missing start (enqueued/executing) or terminal (complete/error/...) records
  are reported as explicit owed items.

A task whose business finished even though one signal was never recorded is
reported as completed_gap (business outcome success with the exact missing
signal named), never as a failure. Absence of a terminal signal by itself is
reported as terminal_missing (result unknown, needs a check), not failure.

Canonical line format (one event per line; quote values containing spaces):

    2026-12-03T09:00:00.123+00:00 consumer=consumer-a queue=course_export
        task_id=export-001 task=course_export.jobs.export_course
        signal=executing attempt=1 retries=3

The TextEventRecorder class can emit these lines directly from a live Huey
instance's signals.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as _dt
import io
import json
import re
import sys
import time
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

if __package__ in (None, ""):  # Allow direct execution: python huey/event_report.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from huey import signals as S  # noqa: E402


# ---------------------------------------------------------------------------
# Signal vocabulary
# ---------------------------------------------------------------------------

SIGNAL_ENQUEUED = S.SIGNAL_ENQUEUED
SIGNAL_SCHEDULED = S.SIGNAL_SCHEDULED
SIGNAL_EXECUTING = S.SIGNAL_EXECUTING
SIGNAL_COMPLETE = S.SIGNAL_COMPLETE
SIGNAL_ERROR = S.SIGNAL_ERROR
SIGNAL_RETRYING = S.SIGNAL_RETRYING
SIGNAL_REVOKED = S.SIGNAL_REVOKED
SIGNAL_EXPIRED = S.SIGNAL_EXPIRED
SIGNAL_CANCELED = S.SIGNAL_CANCELED
SIGNAL_INTERRUPTED = S.SIGNAL_INTERRUPTED
SIGNAL_TIMEOUT = S.SIGNAL_TIMEOUT
SIGNAL_LOCKED = S.SIGNAL_LOCKED
SIGNAL_RATE_LIMITED = S.SIGNAL_RATE_LIMITED

#: Signals that mark the end of one execution attempt.
ATTEMPT_END_SIGNALS = frozenset((
    SIGNAL_COMPLETE,
    SIGNAL_ERROR,
    SIGNAL_TIMEOUT,
    SIGNAL_RATE_LIMITED,
    SIGNAL_LOCKED,
    SIGNAL_CANCELED,
    SIGNAL_INTERRUPTED,
    SIGNAL_REVOKED,
    SIGNAL_EXPIRED,
))

#: Abnormal attempt endings that Huey may follow with retrying.
FAILURE_SIGNALS = frozenset((
    SIGNAL_ERROR,
    SIGNAL_TIMEOUT,
    SIGNAL_RATE_LIMITED,
    SIGNAL_LOCKED,
    SIGNAL_CANCELED,
    SIGNAL_INTERRUPTED,
))

#: Pre-execution skips that legitimately have no executing event.
SKIP_SIGNALS = frozenset((SIGNAL_REVOKED, SIGNAL_EXPIRED))

#: Outcome signals that normally only appear after an executing event.
POST_EXECUTION_SIGNALS = frozenset((
    SIGNAL_COMPLETE,
    SIGNAL_ERROR,
    SIGNAL_TIMEOUT,
    SIGNAL_RATE_LIMITED,
    SIGNAL_LOCKED,
    SIGNAL_CANCELED,
    SIGNAL_INTERRUPTED,
))

#: Phase rank used to break ties when several events share a timestamp.
PHASE_RANK = {
    SIGNAL_ENQUEUED: 0,
    SIGNAL_SCHEDULED: 1,
    SIGNAL_EXECUTING: 2,
    SIGNAL_REVOKED: 2,
    SIGNAL_EXPIRED: 2,
    SIGNAL_ERROR: 3,
    SIGNAL_TIMEOUT: 3,
    SIGNAL_RATE_LIMITED: 3,
    SIGNAL_LOCKED: 3,
    SIGNAL_CANCELED: 3,
    SIGNAL_INTERRUPTED: 3,
    SIGNAL_RETRYING: 4,
    SIGNAL_COMPLETE: 5,
}

#: Tolerated spellings for the signal field / JSON event key.
SIGNAL_ALIASES: Dict[str, str] = {
    SIGNAL_ENQUEUED: SIGNAL_ENQUEUED,
    "enqueue": SIGNAL_ENQUEUED,
    "enqueued_task": SIGNAL_ENQUEUED,
    SIGNAL_SCHEDULED: SIGNAL_SCHEDULED,
    "schedule": SIGNAL_SCHEDULED,
    "retry_scheduled": SIGNAL_SCHEDULED,
    "retry-scheduled": SIGNAL_SCHEDULED,
    "retry scheduled": SIGNAL_SCHEDULED,
    SIGNAL_EXECUTING: SIGNAL_EXECUTING,
    "execute": SIGNAL_EXECUTING,
    "executed_start": SIGNAL_EXECUTING,
    "start": SIGNAL_EXECUTING,
    "started": SIGNAL_EXECUTING,
    SIGNAL_COMPLETE: SIGNAL_COMPLETE,
    "completed": SIGNAL_COMPLETE,
    "executed": SIGNAL_COMPLETE,  # Old Huey releases used "executed".
    "done": SIGNAL_COMPLETE,
    "success": SIGNAL_COMPLETE,
    "succeeded": SIGNAL_COMPLETE,
    "finished": SIGNAL_COMPLETE,
    SIGNAL_ERROR: SIGNAL_ERROR,
    "failed": SIGNAL_ERROR,
    "failure": SIGNAL_ERROR,
    "exception": SIGNAL_ERROR,
    SIGNAL_RETRYING: SIGNAL_RETRYING,
    "retry": SIGNAL_RETRYING,
    "retrying_task": SIGNAL_RETRYING,
    "retry_queued": SIGNAL_RETRYING,
    SIGNAL_REVOKED: SIGNAL_REVOKED,
    "revoke": SIGNAL_REVOKED,
    SIGNAL_EXPIRED: SIGNAL_EXPIRED,
    "expire": SIGNAL_EXPIRED,
    SIGNAL_CANCELED: SIGNAL_CANCELED,
    "cancelled": SIGNAL_CANCELED,
    "cancel": SIGNAL_CANCELED,
    SIGNAL_INTERRUPTED: SIGNAL_INTERRUPTED,
    "interrupt": SIGNAL_INTERRUPTED,
    SIGNAL_TIMEOUT: SIGNAL_TIMEOUT,
    "timed_out": SIGNAL_TIMEOUT,
    "timed-out": SIGNAL_TIMEOUT,
    "timeout_error": SIGNAL_TIMEOUT,
    SIGNAL_LOCKED: SIGNAL_LOCKED,
    "lock": SIGNAL_LOCKED,
    SIGNAL_RATE_LIMITED: SIGNAL_RATE_LIMITED,
    "rate_limited": SIGNAL_RATE_LIMITED,
    "ratelimited": SIGNAL_RATE_LIMITED,
    "rate_limit": SIGNAL_RATE_LIMITED,
}

#: Canonical signal names searched for in free-text log lines.
CANONICAL_SIGNAL_TOKENS = sorted(
    [getattr(S, name) for name in dir(S) if name.startswith("SIGNAL_")],
    key=len, reverse=True)


# ---------------------------------------------------------------------------
# Report statuses
# ---------------------------------------------------------------------------

STATUS_COMPLETED = "completed"
STATUS_COMPLETED_GAP = "completed_gap"
STATUS_RETRY_PENDING = "retry_pending"
STATUS_FAILED_EXHAUSTED = "failed_exhausted"
STATUS_TERMINATED = "terminated"
STATUS_RUNNING = "running"
STATUS_QUEUED = "queued"
STATUS_TERMINAL_MISSING = "terminal_missing"
STATUS_UNKNOWN = "unknown"

STATUS_LABELS_ZH: Dict[str, str] = {
    STATUS_COMPLETED: "已完成",
    STATUS_COMPLETED_GAP: "已完成·欠信号",
    STATUS_RETRY_PENDING: "待自动重试",
    STATUS_FAILED_EXHAUSTED: "失败终态·无后续",
    STATUS_TERMINATED: "已终止·无后续",
    STATUS_RUNNING: "执行中",
    STATUS_QUEUED: "排队待执行",
    STATUS_TERMINAL_MISSING: "缺终止信号·待确认",
    STATUS_UNKNOWN: "无法判定",
}

#: Table ordering for the default severity sort (most actionable first).
STATUS_ORDER = {
    STATUS_RETRY_PENDING: 0,
    STATUS_TERMINAL_MISSING: 1,
    STATUS_RUNNING: 2,
    STATUS_FAILED_EXHAUSTED: 3,
    STATUS_TERMINATED: 4,
    STATUS_COMPLETED_GAP: 5,
    STATUS_COMPLETED: 6,
    STATUS_QUEUED: 7,
    STATUS_UNKNOWN: 8,
}

KIND_LABELS_ZH = {
    "start": "起始",
    "terminal": "终止",
    "retry": "重试",
    "record": "记录",
}

OUTCOME_SUCCESS = "success"
OUTCOME_FAILURE = "failure"
OUTCOME_SKIPPED = "skipped"
OUTCOME_PENDING = "pending"
OUTCOME_UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Event:
    """One parsed consumer text event."""

    seq: int
    source: str
    line_no: int
    raw: str
    signal: Optional[str] = None
    signal_inferred: bool = False
    evidence: Optional[str] = None
    ts: Optional[float] = None
    ts_raw: Optional[str] = None
    consumer: Optional[str] = None
    queue: Optional[str] = None
    task_id: Optional[str] = None
    task_name: Optional[str] = None
    attempt: Optional[int] = None
    retries: Optional[int] = None
    error: Optional[str] = None
    fields: Dict[str, Any] = dataclasses.field(default_factory=dict)
    note: Optional[str] = None


@dataclasses.dataclass
class MissingSignal:
    """An expected signal record that is absent from the text stream."""

    kind: str           # start | terminal | retry | record
    signal: str         # Signal token owed, e.g. enqueued or complete.
    label: str          # Human readable (Chinese) description.
    detail: str = ""


@dataclasses.dataclass
class AttemptRecord:
    """One real execution attempt (an executing event plus its end)."""

    index: int
    start_seq: Optional[int] = None
    end_signal: Optional[str] = None
    end_seq: Optional[int] = None
    error: Optional[str] = None
    retried: bool = False
    consumer: Optional[str] = None
    queue: Optional[str] = None


@dataclasses.dataclass
class TaskReport:
    """Assembled timeline and triage verdict for one task id."""

    task_id: str
    task_name: Optional[str] = None
    queues: List[str] = dataclasses.field(default_factory=list)
    queue: Optional[str] = None
    consumers: List[str] = dataclasses.field(default_factory=list)
    events: List[Event] = dataclasses.field(default_factory=list)
    timeline: List[str] = dataclasses.field(default_factory=list)
    attempts: int = 0
    attempt_records: List[AttemptRecord] = dataclasses.field(
        default_factory=list)
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    last_signal: Optional[str] = None
    status: str = STATUS_UNKNOWN
    status_label: str = STATUS_LABELS_ZH[STATUS_UNKNOWN]
    business_outcome: str = OUTCOME_UNKNOWN
    will_auto_retry: bool = False
    no_followup: bool = False
    retry_remaining: Optional[int] = None
    missing: List[MissingSignal] = dataclasses.field(default_factory=list)
    notes: List[str] = dataclasses.field(default_factory=list)
    out_of_order: bool = False

    def missing_tokens(self) -> List[str]:
        return [item.signal for item in self.missing]

    def row_note(self) -> str:
        if self.notes:
            return self.notes[0]
        if self.status in (STATUS_FAILED_EXHAUSTED, STATUS_TERMINATED):
            for record in reversed(self.attempt_records):
                if record.error:
                    return "末次错误: %s" % record.error
        return ""

    def to_dict(self) -> Dict[str, Any]:
        data = dataclasses.asdict(self)
        data["status_label"] = self.status_label
        data["missing"] = [dataclasses.asdict(m) for m in self.missing]
        return data


@dataclasses.dataclass
class Report:
    """Assembly result for one or more event sources."""

    tasks: List[TaskReport] = dataclasses.field(default_factory=list)
    events: List[Event] = dataclasses.field(default_factory=list)
    unparsed: List[Event] = dataclasses.field(default_factory=list)
    sources: List[str] = dataclasses.field(default_factory=list)
    warnings: List[str] = dataclasses.field(default_factory=list)
    total_lines: int = 0
    out_of_order_pairs: int = 0
    generated_at: float = dataclasses.field(default_factory=time.time)

    def task_map(self) -> Dict[str, TaskReport]:
        return {task.task_id: task for task in self.tasks}

    def get(self, task_id: str) -> Optional[TaskReport]:
        return self.task_map().get(task_id)

    def summary(self) -> Dict[str, Any]:
        by_status = Counter(task.status for task in self.tasks)
        missing_items = sum(len(task.missing) for task in self.tasks)
        tasks_with_missing = sum(1 for task in self.tasks if task.missing)
        return {
            "tasks": len(self.tasks),
            "event_lines": self.total_lines,
            "parsed_events": len(self.events),
            "unparsed_lines": len(self.unparsed),
            "by_status": dict(sorted(by_status.items(),
                                    key=lambda kv: STATUS_ORDER.get(kv[0], 99))),
            "will_auto_retry": sum(1 for t in self.tasks
                                   if t.will_auto_retry),
            "no_followup": sum(1 for t in self.tasks if t.no_followup),
            "tasks_with_missing": tasks_with_missing,
            "missing_items": missing_items,
            "out_of_order_tasks": sum(1 for t in self.tasks
                                      if t.out_of_order),
            "out_of_order_pairs": self.out_of_order_pairs,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": _dt.datetime.fromtimestamp(
                self.generated_at, tz=_dt.timezone.utc).isoformat(),
            "sources": self.sources,
            "summary": self.summary(),
            "warnings": self.warnings,
            "tasks": [task.to_dict() for task in self.tasks],
        }


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

_TS_PREFIX_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?"
    r"(?:Z|[+-]\d{2}:?\d{2})?|\d{13}(?:\.\d+)?|\d{10}(?:\.\d+)?)(?![0-9])")

_KV_RE = re.compile(
    r"([^\W\d_][\w.\-]*)\s*[=:]\s*"
    r'("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s,;]+)')

_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

_SUCCESS_LOG_RE = re.compile(
    r"(?P<task>[A-Za-z0-9][\w.\-]*?)\s+executed\s+in\s+"
    r"[0-9]+(?:\.[0-9]+)?\s*s\b", re.IGNORECASE)

_KEY_ALIASES: Dict[str, str] = {
    "ts": "ts", "timestamp": "ts", "time": "ts", "@timestamp": "ts",
    "datetime": "ts", "date": "ts", "log_time": "ts",
    "consumer": "consumer", "consumer_name": "consumer",
    "consumer_id": "consumer", "source": "consumer", "src": "consumer",
    "worker": "consumer", "worker_id": "consumer", "node": "consumer",
    "host": "consumer", "from": "consumer", "origin": "consumer",
    "queue": "queue", "queue_name": "queue", "queue_id": "queue",
    "q": "queue", "channel": "queue", "routing_key": "queue",
    "task_id": "task_id", "taskid": "task_id", "task-id": "task_id",
    "tid": "task_id", "id": "task_id", "job_id": "task_id",
    "jobid": "task_id",
    "task": "task_name", "task_name": "task_name",
    "task_func": "task_name", "function": "task_name", "name": "task_name",
    "signal": "signal", "event": "signal", "event_type": "signal",
    "type": "signal", "sig": "signal",
    "attempt": "attempt", "attempt_no": "attempt",
    "attempt_number": "attempt", "try": "attempt",
    "attempts": "attempt", "execution": "attempt",
    "retries": "retries", "retries_left": "retries",
    "retry": "retries", "retry_count": "retries",
    "retry_left": "retries", "remaining_retries": "retries",
    "error": "error", "err": "error", "exception": "error",
    "error_message": "error", "reason": "error", "message": "error",
    "msg": "error", "detail": "error",
    # Chinese field names for locally exported text events.
    "时间": "ts", "时间戳": "ts", "时刻": "ts",
    "消费者": "consumer", "消费者名": "consumer", "消费者名称": "consumer",
    "来源": "consumer", "节点": "consumer", "工作进程": "consumer",
    "队列": "queue", "队列名": "queue", "队列来源": "queue", "队列名称": "queue",
    "任务id": "task_id", "任务编号": "task_id", "任务标识": "task_id",
    "任务": "task_name", "任务名": "task_name", "任务名称": "task_name",
    "信号": "signal", "事件": "signal", "事件类型": "signal", "状态": "signal",
    "尝试": "attempt", "尝试次数": "attempt", "执行次数": "attempt", "第几次": "attempt",
    "重试": "retries", "重试次数": "retries", "剩余重试": "retries",
    "错误": "error", "异常": "error", "错误信息": "error", "原因": "error",
}

_INT_RE = re.compile(r"-?\d+")

#: Chinese signal labels accepted in the signal field or free-text lines.
CHINESE_SIGNAL_ALIASES: Dict[str, str] = {
    "入队": SIGNAL_ENQUEUED,
    "已入队": SIGNAL_ENQUEUED,
    "进入队列": SIGNAL_ENQUEUED,
    "调度": SIGNAL_SCHEDULED,
    "已调度": SIGNAL_SCHEDULED,
    "延迟调度": SIGNAL_SCHEDULED,
    "执行中": SIGNAL_EXECUTING,
    "开始执行": SIGNAL_EXECUTING,
    "正在执行": SIGNAL_EXECUTING,
    "执行": SIGNAL_EXECUTING,
    "完成": SIGNAL_COMPLETE,
    "已完成": SIGNAL_COMPLETE,
    "执行成功": SIGNAL_COMPLETE,
    "成功": SIGNAL_COMPLETE,
    "错误": SIGNAL_ERROR,
    "失败": SIGNAL_ERROR,
    "异常": SIGNAL_ERROR,
    "报错": SIGNAL_ERROR,
    "重试": SIGNAL_RETRYING,
    "正在重试": SIGNAL_RETRYING,
    "将重试": SIGNAL_RETRYING,
    "重新排队": SIGNAL_RETRYING,
    "撤销": SIGNAL_REVOKED,
    "已撤销": SIGNAL_REVOKED,
    "过期": SIGNAL_EXPIRED,
    "已过期": SIGNAL_EXPIRED,
    "超时": SIGNAL_TIMEOUT,
    "任务超时": SIGNAL_TIMEOUT,
    "取消": SIGNAL_CANCELED,
    "已取消": SIGNAL_CANCELED,
    "中断": SIGNAL_INTERRUPTED,
    "被中断": SIGNAL_INTERRUPTED,
    "限流": SIGNAL_RATE_LIMITED,
    "速率限制": SIGNAL_RATE_LIMITED,
    "锁定": SIGNAL_LOCKED,
    "获取锁失败": SIGNAL_LOCKED,
}


def parse_timestamp(value: Any) -> Optional[float]:
    """Parse an ISO/epoch timestamp into epoch seconds (UTC-ish float)."""
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        if number > 1e12:  # epoch milliseconds
            number /= 1000.0
        return number
    text = str(value).strip()
    if not text:
        return None
    if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        number = float(text)
        if number > 1e12:
            number /= 1000.0
        return number
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = _dt.datetime.fromisoformat(candidate.replace(",", "."))
    except ValueError:
        parsed = None
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                    "%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S",
                    "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
            try:
                parsed = _dt.datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        # Naive timestamps are interpreted as UTC for deterministic ordering.
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed.timestamp()


def _unquote(token: str) -> str:
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        try:
            import ast
            value = ast.literal_eval(token)
            return str(value)
        except (ValueError, SyntaxError):
            return token[1:-1].replace('\\"', '"').replace("\\'", "'")
    return token


def _coerce_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    match = _INT_RE.search(str(value))
    return int(match.group(0)) if match else None


def _canonical_signal(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    stripped = str(raw).strip()
    if stripped in CHINESE_SIGNAL_ALIASES:
        return CHINESE_SIGNAL_ALIASES[stripped]
    key = str(raw).strip().lower().replace("_", "-")
    if key in SIGNAL_ALIASES:
        return SIGNAL_ALIASES[key]
    compact = key.replace("-", "").replace(" ", "")
    for alias, canonical in SIGNAL_ALIASES.items():
        if alias.replace("-", "").replace(" ", "") == compact:
            return canonical
    return stripped.lower() or None


def _extract_task_id(line: str, fields: Dict[str, str]) -> Optional[str]:
    for key in ("task_id", "tid", "id", "job_id"):
        value = fields.get(key)
        if value:
            return value
    task_value = fields.get("task_name")
    if task_value:
        if ":" in task_value:
            tail = task_value.split(":", 1)[1].strip()
            if tail:
                return tail.split()[0]
        if _UUID_RE.fullmatch(task_value.strip()):
            return task_value.strip()
        if re.fullmatch(r"[A-Za-z0-9][\w.\-]{2,}", task_value.strip()):
            # A dotted function path is not an id; a bare identifier may be.
            if "." not in task_value:
                return task_value.strip()
    match = _UUID_RE.search(line)
    if match:
        return match.group(0)
    match = _SUCCESS_LOG_RE.search(line)
    if match:
        return match.group("task")
    match = re.search(
        r"task[_-]?id\s*[=:]\s*[\"']?([A-Za-z0-9][\w:.\-]*)",
        line, re.IGNORECASE)
    if match:
        return match.group(1)
    match = re.search(r":\s*([A-Za-z0-9][\w.\-]{2,})\s+executed\s+in",
                      line, re.IGNORECASE)
    if match:
        return match.group(1)
    return None


def _infer_signal_from_text(line: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (canonical signal, evidence) inferred from a free-text line."""
    success = _SUCCESS_LOG_RE.search(line)
    if success:
        return SIGNAL_COMPLETE, "consumer_success_log"
    candidates: List[Tuple[int, int, str, str]] = []
    for token in CANONICAL_SIGNAL_TOKENS:
        pattern = re.compile(
            r"(?<![A-Za-z0-9_])" + re.escape(token) + r"(?![A-Za-z0-9_])",
            re.IGNORECASE)
        match = pattern.search(line)
        if match:
            candidates.append((match.start(), len(token), token, "log_text"))
    for label, canonical in CHINESE_SIGNAL_ALIASES.items():
        position = line.find(label)
        if position >= 0:
            candidates.append((position, len(label), canonical,
                               "chinese_log_text"))
    if candidates:
        candidates.sort(key=lambda item: (item[0], -item[1]))
        _, _, signal, evidence = candidates[0]
        return signal, evidence
    return None, None


def _kv_pairs(line: str) -> Dict[str, str]:
    pairs: Dict[str, str] = {}
    for match in _KV_RE.finditer(line):
        raw_key = match.group(1).strip().lower()
        value = _unquote(match.group(2))
        mapped = _KEY_ALIASES.get(raw_key, raw_key)
        pairs[mapped] = value
        pairs[raw_key] = value
    return pairs


def parse_event_line(line: str, seq: int = 0, source: str = "<text>",
                     line_no: int = 0) -> Event:
    """Parse one text line into an Event.

    Lines without a recognizable signal are returned with signal=None so
    callers can count them as unparsed noise.
    """
    event = Event(seq=seq, source=source, line_no=line_no, raw=line.rstrip())
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        event.note = "blank_or_comment"
        return event

    ts_match = _TS_PREFIX_RE.search(stripped)
    if ts_match and ts_match.start() <= 1:
        event.ts_raw = ts_match.group(1)
        event.ts = parse_timestamp(ts_match.group(1))

    fields: Dict[str, str] = {}
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
            if isinstance(payload, dict):
                for raw_key, raw_value in payload.items():
                    if raw_value is None:
                        continue
                    key = str(raw_key).strip().lower()
                    mapped = _KEY_ALIASES.get(key, key)
                    if mapped == "ts":
                        event.ts_raw = str(raw_value)
                        event.ts = parse_timestamp(raw_value)
                    elif mapped in ("attempt", "retries"):
                        coerced = _coerce_int(raw_value)
                        if coerced is not None:
                            setattr(event, mapped, coerced)
                    elif isinstance(raw_value, str):
                        fields[mapped] = raw_value
                    else:
                        fields[mapped] = json.dumps(raw_value, ensure_ascii=False)
        except (ValueError, TypeError):
            fields.update(_kv_pairs(stripped))
    else:
        fields.update(_kv_pairs(stripped))

    for key, value in fields.items():
        if key == "ts":
            event.ts_raw = value
            event.ts = parse_timestamp(value)
        elif key == "consumer":
            event.consumer = value
        elif key == "queue":
            event.queue = value
        elif key == "task_name" and event.task_name is None:
            event.task_name = value
        elif key == "error" and event.error is None:
            event.error = value
        elif key in ("attempt", "retries"):
            coerced = _coerce_int(value)
            if coerced is not None:
                setattr(event, key, coerced)
        else:
            event.fields[key] = value

    signal_raw = fields.get("signal")
    if signal_raw:
        event.signal = _canonical_signal(signal_raw)
    else:
        inferred, evidence = _infer_signal_from_text(stripped)
        if inferred is not None:
            event.signal = inferred
            event.signal_inferred = True
            event.evidence = evidence

    event.task_id = _extract_task_id(stripped, fields)
    if event.task_name is None and fields.get("task_name"):
        event.task_name = fields["task_name"]
    return event


def parse_text(text: str, source: str = "<text>") -> Tuple[List[Event],
                                                            List[Event]]:
    """Parse a blob of event text; return (recognized, unparsed)."""
    recognized: List[Event] = []
    unparsed: List[Event] = []
    seq = 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.strip().startswith("#"):
            continue
        seq += 1
        event = parse_event_line(line, seq=seq, source=source,
                                 line_no=line_no)
        if event.signal is not None:
            recognized.append(event)
        else:
            unparsed.append(event)
    return recognized, unparsed


def report_from_text(text: str, source: str = "<text>") -> Report:
    events, unparsed = parse_text(text, source=source)
    report = assemble(events, unparsed=unparsed, sources=[source])
    report.total_lines = len(text.splitlines())
    return report


def _iter_source_files(paths: Sequence[str]) -> List[Path]:
    files: List[Path] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix.lower() in (
                        ".log", ".txt", ".jsonl", ".events"):
                    files.append(child)
        elif path.exists():
            files.append(path)
        else:
            raise FileNotFoundError(str(path))
    return files


def load_paths(paths: Sequence[str], encoding: str = "utf-8") -> Report:
    """Load and assemble event lines from files and/or directories."""
    if not paths:
        text = sys.stdin.read()
        events, unparsed = parse_text(text, source="<stdin>")
        report = assemble(events, unparsed=unparsed, sources=["<stdin>"])
        report.total_lines = len(text.splitlines())
        return report

    files = _iter_source_files(paths)
    events: List[Event] = []
    unparsed: List[Event] = []
    sources: List[str] = []
    total_lines = 0
    seq = 0
    for path in files:
        source = str(path)
        sources.append(source)
        with path.open("r", encoding=encoding, errors="replace") as handle:
            text = handle.read()
        total_lines += len(text.splitlines())
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip() or line.strip().startswith("#"):
                continue
            seq += 1
            event = parse_event_line(line, seq=seq, source=source,
                                     line_no=line_no)
            if event.signal is not None:
                events.append(event)
            else:
                unparsed.append(event)
    report = assemble(events, unparsed=unparsed, sources=sources)
    report.total_lines = total_lines
    return report


# ---------------------------------------------------------------------------
# Assembly / classification
# ---------------------------------------------------------------------------

def _event_sort_key(event: Event) -> Tuple[int, float, int]:
    # Event time is the primary order; ingestion/parse sequence is the stable
    # tie-break. A static signal-phase rank must NOT override sequence here:
    # across retry cycles the same signal (e.g. enqueued) recurs and a phase
    # rank would move cycle 2's start ahead of cycle 1's failure.
    return (
        0 if event.ts is not None else 1,
        event.ts if event.ts is not None else 0.0,
        event.seq,
    )


def _unique_in_order(values: Iterable[Optional[str]]) -> List[str]:
    seen = set()
    result: List[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def assemble(events: Sequence[Event],
             unparsed: Optional[Sequence[Event]] = None,
             sources: Optional[Sequence[str]] = None) -> Report:
    """Correlate events by task id and build classified TaskReport rows."""
    report = Report(events=list(events),
                    unparsed=list(unparsed or []),
                    sources=list(sources or []))
    groups: Dict[str, List[Event]] = {}
    for event in events:
        key = event.task_id or "~unidentified#%d" % event.seq
        groups.setdefault(key, []).append(event)

    for task_id, group in groups.items():
        ordered = sorted(group, key=_event_sort_key)
        task = TaskReport(task_id=task_id, events=ordered)
        task.task_name = next((e.task_name for e in ordered
                               if e.task_name), None)
        task.queues = _unique_in_order(e.queue for e in ordered)
        task.consumers = _unique_in_order(e.consumer for e in ordered)
        queue_counts = Counter(e.queue for e in ordered if e.queue)
        task.queue = queue_counts.most_common(1)[0][0] \
            if queue_counts else None
        task.first_ts = min((e.ts for e in ordered if e.ts is not None),
                            default=None)
        task.last_ts = max((e.ts for e in ordered if e.ts is not None),
                           default=None)
        task.retry_remaining = next(
            (e.retries for e in reversed(ordered) if e.retries is not None),
            None)

        seqs = [e.seq for e in ordered]
        if len(seqs) > 1:
            inversions = sum(1 for i in range(len(seqs))
                             for j in range(i + 1, len(seqs))
                             if seqs[i] > seqs[j])
            if inversions:
                task.out_of_order = True
                report.out_of_order_pairs += inversions
                report.warnings.append(
                    "任务 %s 的事件在文本中乱序（%d 对逆序），已按时间戳/"
                    "生命周期重排" % (task_id, inversions))

        _build_attempts(task)
        _classify(task)
        report.tasks.append(task)

    report.tasks.sort(key=lambda t: (
        t.first_ts is None, t.first_ts or 0.0, t.task_id))
    return report


def _build_attempts(task: TaskReport) -> None:
    open_record: Optional[AttemptRecord] = None
    for event in task.events:
        signal = event.signal
        if signal == SIGNAL_EXECUTING:
            record = AttemptRecord(
                index=len(task.attempt_records) + 1,
                start_seq=event.seq, consumer=event.consumer,
                queue=event.queue)
            task.attempt_records.append(record)
            open_record = record
        elif signal in ATTEMPT_END_SIGNALS:
            if open_record is not None:
                open_record.end_signal = signal
                open_record.end_seq = event.seq
                if signal in FAILURE_SIGNALS and event.error:
                    open_record.error = event.error
                open_record = None
            # REVOKED/EXPIRED arrive without EXECUTING; nothing to close.
        elif signal == SIGNAL_RETRYING and task.attempt_records:
            task.attempt_records[-1].retried = True

    task.attempts = sum(1 for e in task.events
                        if e.signal == SIGNAL_EXECUTING)
    task.timeline = [e.signal or "?" for e in task.events]
    task.last_signal = task.timeline[-1] if task.timeline else None


def _add_missing(task: TaskReport, kind: str, signal: str, label: str,
                 detail: str = "") -> None:
    if any(item.signal == signal and item.kind == kind
           for item in task.missing):
        return
    task.missing.append(MissingSignal(kind=kind, signal=signal, label=label,
                                     detail=detail))


def _classify(task: TaskReport) -> None:
    sigs = task.timeline
    sig_set = set(sigs)
    last_sig = task.last_signal
    complete_events = [e for e in task.events
                       if e.signal == SIGNAL_COMPLETE]
    explicit_complete = [e for e in complete_events
                         if not e.signal_inferred]

    if task.task_id.startswith("~unidentified#"):
        task.status = STATUS_UNKNOWN
        task.status_label = STATUS_LABELS_ZH[STATUS_UNKNOWN]
        task.business_outcome = OUTCOME_UNKNOWN
        task.notes.append("存在无法关联任务 ID 的信号行，已单独列示")
        return

    # ---- Start-signal gaps ------------------------------------------------
    if SIGNAL_ENQUEUED not in sig_set and (
            SIGNAL_EXECUTING in sig_set or
            any(s in POST_EXECUTION_SIGNALS for s in sigs) or
            SIGNAL_RETRYING in sig_set):
        _add_missing(
            task, "start", SIGNAL_ENQUEUED,
            "缺起始信号 enqueued（入队/队列来源记录）",
            "未采集到 enqueued 行；任务仍由其余信号关联，队列来源取自有 "
            "queue 字段的事件")

    if SIGNAL_EXECUTING not in sig_set and any(
            s in POST_EXECUTION_SIGNALS for s in sigs):
        _add_missing(
            task, "start", SIGNAL_EXECUTING,
            "缺执行起始信号 executing",
            "已出现执行结果信号但没有 executing 记录")

    # A failed attempt followed by another execution without a RETRYING
    # marker means the retry signal line was dropped while work continued.
    for record in task.attempt_records:
        if record.end_signal in FAILURE_SIGNALS and not record.retried:
            later_executing = any(
                r.index > record.index for r in task.attempt_records)
            if later_executing:
                _add_missing(
                    task, "retry", SIGNAL_RETRYING,
                    "缺重试信号 retrying（重试实际已发生）",
                    "第 %d 次尝试 %s 后直接出现后续 executing，"
                    "retrying 记录可能未采集" % (
                        record.index, record.end_signal))

    # ---- Tail-based disposition ------------------------------------------
    if last_sig == SIGNAL_COMPLETE:
        task.business_outcome = OUTCOME_SUCCESS
        task.will_auto_retry = False
        task.no_followup = True
        task.status = STATUS_COMPLETED
        task.status_label = STATUS_LABELS_ZH[STATUS_COMPLETED]
        if not explicit_complete and complete_events:
            evidence = complete_events[-1].evidence or "log_text"
            evidence_zh = {
                "consumer_success_log": "消费者成功日志（executed in 秒级耗时）",
                "log_text": "消费者文本日志中的完成信号",
                "chinese_log_text": "中文文本中的完成信号描述",
            }.get(evidence, evidence)
            _add_missing(
                task, "terminal", SIGNAL_COMPLETE,
                "缺显式终止信号 complete（业务已完成）",
                "未采集到 signal=complete 记录；%s 佐证业务照常完成"
                % evidence_zh)
            task.notes.append("业务已完成，但 complete 信号记录欠采")
        elif task.missing:
            task.notes.append("业务已完成；存在欠记录信号: %s"
                              % ", ".join(task.missing_tokens()))
        elif task.attempts > 1:
            task.notes.append("经 %d 次执行尝试后成功（自动重试生效）"
                              % task.attempts)

    elif last_sig == SIGNAL_RETRYING:
        task.status = STATUS_RETRY_PENDING
        task.status_label = STATUS_LABELS_ZH[STATUS_RETRY_PENDING]
        task.business_outcome = OUTCOME_PENDING
        task.will_auto_retry = True
        task.no_followup = False
        task.notes.append("末次失败后 Huey 已发出 retrying，等待重新执行")

    elif last_sig in (SIGNAL_ENQUEUED, SIGNAL_SCHEDULED):
        retry_chain = SIGNAL_RETRYING in sig_set or any(
            r.retried for r in task.attempt_records)
        if retry_chain:
            task.status = STATUS_RETRY_PENDING
            task.status_label = STATUS_LABELS_ZH[STATUS_RETRY_PENDING]
            task.business_outcome = OUTCOME_PENDING
            task.will_auto_retry = True
            task.no_followup = False
            if last_sig == SIGNAL_SCHEDULED:
                task.notes.append("重试已按退避/延迟调度（scheduled），"
                                  "到期后自动执行")
            else:
                task.notes.append("重试任务已重新入队（enqueued），"
                                  "等待消费者领取")
        else:
            task.status = STATUS_QUEUED
            task.status_label = STATUS_LABELS_ZH[STATUS_QUEUED]
            task.business_outcome = OUTCOME_PENDING
            task.will_auto_retry = False
            task.no_followup = False
            if last_sig == SIGNAL_SCHEDULED:
                task.notes.append("任务已调度（scheduled），等待到达 ETA")
            else:
                task.notes.append("任务已入队（enqueued），尚未观察到执行")

    elif last_sig == SIGNAL_EXECUTING:
        task.status = STATUS_TERMINAL_MISSING
        task.status_label = STATUS_LABELS_ZH[STATUS_TERMINAL_MISSING]
        task.business_outcome = OUTCOME_UNKNOWN
        task.will_auto_retry = False
        task.no_followup = False
        _add_missing(
            task, "terminal", "complete/error",
            "缺终止信号（complete/error/timeout/...）",
            "最后一条信号为 executing，未见本次尝试结束记录；"
            "任务可能仍在执行，也可能终止信号未采集，需值班确认")
        task.notes.append("执行已开始但无终止记录，不能判定为失败")

    elif last_sig == SIGNAL_REVOKED:
        task.status = STATUS_TERMINATED
        task.status_label = STATUS_LABELS_ZH[STATUS_TERMINATED]
        task.business_outcome = OUTCOME_SKIPPED
        task.will_auto_retry = False
        task.no_followup = True
        task.notes.append("任务已被撤销（revoked），未执行，无后续重试")

    elif last_sig == SIGNAL_EXPIRED:
        task.status = STATUS_TERMINATED
        task.status_label = STATUS_LABELS_ZH[STATUS_TERMINATED]
        task.business_outcome = OUTCOME_SKIPPED
        task.will_auto_retry = False
        task.no_followup = True
        task.notes.append("任务已过期（expired），未执行，无后续重试")

    elif last_sig == SIGNAL_CANCELED:
        task.status = STATUS_TERMINATED
        task.status_label = STATUS_LABELS_ZH[STATUS_TERMINATED]
        task.business_outcome = OUTCOME_SKIPPED
        task.will_auto_retry = False
        task.no_followup = True
        task.notes.append("任务被取消（canceled）且未安排重试，无后续")

    elif last_sig == SIGNAL_INTERRUPTED:
        task.status = STATUS_TERMINATED
        task.status_label = STATUS_LABELS_ZH[STATUS_TERMINATED]
        task.business_outcome = OUTCOME_FAILURE
        task.will_auto_retry = False
        task.no_followup = True
        task.notes.append("消费者中断（interrupted），信号流中未见后续重试，"
                          "必要时人工重新触发")

    elif last_sig in (SIGNAL_LOCKED, SIGNAL_RATE_LIMITED):
        task.status = STATUS_TERMINATED
        task.status_label = STATUS_LABELS_ZH[STATUS_TERMINATED]
        task.business_outcome = OUTCOME_SKIPPED
        task.will_auto_retry = False
        task.no_followup = True
        why = "获取锁失败（locked）" if last_sig == SIGNAL_LOCKED \
            else "触发限流（rate-limited）"
        task.notes.append("%s且未安排重试，本次无后续" % why)

    elif last_sig in (SIGNAL_ERROR, SIGNAL_TIMEOUT):
        task.status = STATUS_FAILED_EXHAUSTED
        task.status_label = STATUS_LABELS_ZH[STATUS_FAILED_EXHAUSTED]
        task.business_outcome = OUTCOME_FAILURE
        task.will_auto_retry = False
        task.no_followup = True
        last_record = task.attempt_records[-1] if task.attempt_records \
            else None
        error = (last_record.error if last_record and last_record.error
                 else None) or next(
            (e.error for e in reversed(task.events) if e.error), None)
        if error:
            task.notes.append("末次错误: %s" % _clip(error, 80))
        if task.retry_remaining == 0:
            task.notes.append("记录的重试额度已用尽（retries=0）")

    else:
        task.status = STATUS_UNKNOWN
        task.status_label = STATUS_LABELS_ZH[STATUS_UNKNOWN]
        task.business_outcome = OUTCOME_UNKNOWN
        task.notes.append("未识别的末次信号: %r" % last_sig)

    # Completed tasks that owe records are data-quality gaps; they remain
    # business successes and are never classified as failures.
    if task.status == STATUS_COMPLETED and task.missing:
        task.status = STATUS_COMPLETED_GAP
        task.status_label = STATUS_LABELS_ZH[STATUS_COMPLETED_GAP]

    if task.queue is None:
        task.notes.append("所有事件均缺少 queue 字段，队列来源未知")
    if not task.consumers:
        task.notes.append("所有事件均缺少 consumer 字段，消费者来源未知")


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _display_width(text: str) -> int:
    width = 0
    for char in str(text):
        if unicodedata.east_asian_width(char) in ("W", "F"):
            width += 2
        elif unicodedata.combining(char):
            width += 0
        else:
            width += 1
    return width


def _clip(text: Any, max_width: int) -> str:
    text = str(text if text is not None else "")
    if _display_width(text) <= max_width:
        return text
    result = ""
    width = 0
    for char in text:
        char_width = 2 if unicodedata.east_asian_width(char) in ("W", "F") \
            else 1
        if width + char_width > max_width - 1:
            return result + "…"
        result += char
        width += char_width
    return result + "…"


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


def sorted_tasks(report: Report, sort: str = "severity") -> List[TaskReport]:
    tasks = list(report.tasks)
    if sort == "time":
        tasks.sort(key=lambda t: (t.first_ts is None, t.first_ts or 0.0,
                                 t.task_id))
    elif sort == "id":
        tasks.sort(key=lambda t: t.task_id)
    else:
        tasks.sort(key=lambda t: (STATUS_ORDER.get(t.status, 99),
                                  t.first_ts is None, t.first_ts or 0.0,
                                  t.task_id))
    return tasks


_COLUMN_MAX = {0: 34, 1: 22, 2: 22, 3: 6, 4: 16, 5: 20, 6: 8, 7: 34, 8: 60}


def _table_rows(report: Report) -> Tuple[List[str], List[List[str]]]:
    headers = ["任务ID", "队列来源", "消费者", "尝试", "末次信号", "判定",
               "自动重试", "欠记录信号", "说明"]
    rows: List[List[str]] = []
    for task in report.tasks:
        missing_cell = ", ".join(
            "%s[%s]" % (item.signal, KIND_LABELS_ZH.get(item.kind,
                                                        item.kind))
            for item in task.missing) or "—"
        rows.append([
            task.task_id,
            task.queue or "未知",
            ",".join(task.consumers) or "未知",
            str(task.attempts),
            task.last_signal or "—",
            task.status_label,
            "是" if task.will_auto_retry else "否",
            missing_cell,
            _clip(task.row_note(), 60),
        ])
    return headers, rows


def render_table(report: Report, sort: str = "severity") -> str:
    """Render just the aligned triage table."""
    ordered = sorted_tasks(report, sort)
    view = dataclasses.replace(report, tasks=ordered)
    headers, rows = _table_rows(view)
    widths = [_display_width(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(
                widths[index],
                min(_display_width(cell), _COLUMN_MAX.get(index, 80)))
    lines = [" | ".join(_pad(h, widths[i]) for i, h in enumerate(headers))]
    lines.append("-+-".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        clipped = [_clip(cell, _COLUMN_MAX.get(i, 80))
                   for i, cell in enumerate(row)]
        lines.append(" | ".join(_pad(cell, widths[i])
                                for i, cell in enumerate(clipped)))
    return "\n".join(lines)


def render_text(report: Report, sort: str = "severity",
                verbose: bool = False) -> str:
    """Render the full human-readable report (table plus detail sections)."""
    output: List[str] = []
    output.append("Huey 消费者事件装配报告")
    output.append("=" * 72)
    if report.sources:
        output.append("事件来源: %s" % ", ".join(report.sources))
    summary = report.summary()
    output.append("汇总: 任务 %(tasks)d 个 | 有效事件 %(parsed_events)d 行 "
                  "| 未识别 %(unparsed_lines)d 行 | 乱序任务 "
                  "%(out_of_order_tasks)d 个" % summary)
    status_parts = ["%s %d" % (STATUS_LABELS_ZH.get(code, code), count)
                    for code, count in summary["by_status"].items()]
    if status_parts:
        output.append("判定分布: %s" % "；".join(status_parts))
    output.append("可自动重试: %d 个 | 已无后续: %d 个 | 欠信号任务: %d 个 "
                  "(共欠 %d 项)" % (
                      summary["will_auto_retry"], summary["no_followup"],
                      summary["tasks_with_missing"],
                      summary["missing_items"]))
    output.append("")
    output.append(render_table(report, sort=sort))

    gap_tasks = [t for t in sorted_tasks(report, sort) if t.missing]
    if gap_tasks:
        output.append("")
        output.append("欠信号明细（标出缺的是哪项）:")
        for task in gap_tasks:
            for item in task.missing:
                output.append("  - %s | 欠 %s(%s) | %s%s" % (
                    task.task_id, item.signal,
                    KIND_LABELS_ZH.get(item.kind, item.kind), item.label,
                    (" — " + item.detail) if item.detail else ""))

    retry_tasks = [t for t in report.tasks if t.will_auto_retry]
    if retry_tasks:
        output.append("")
        output.append("仍可自动重试:")
        for task in retry_tasks:
            output.append("  - %s | 已尝试 %d 次 | 末次信号 %s | %s" % (
                task.task_id, task.attempts, task.last_signal,
                task.row_note()))

    dead_tasks = [t for t in report.tasks
                  if t.no_followup and t.status in (
                      STATUS_FAILED_EXHAUSTED, STATUS_TERMINATED)]
    if dead_tasks:
        output.append("")
        output.append("已无后续（需人工介入）:")
        for task in dead_tasks:
            output.append("  - %s | %s | 尝试 %d 次 | %s" % (
                task.task_id, task.status_label, task.attempts,
                task.row_note()))

    if verbose:
        output.append("")
        output.append("任务时间线:")
        for task in sorted_tasks(report, sort):
            output.append("  [%s] %s" % (task.task_id,
                                         " → ".join(task.timeline)))

    if report.warnings:
        output.append("")
        output.append("装配提示:")
        for warning in report.warnings[:20]:
            output.append("  ! %s" % warning)
        if len(report.warnings) > 20:
            output.append("  ! …另有 %d 条提示" % (len(report.warnings) - 20))

    if report.unparsed:
        output.append("")
        output.append("未识别行（不计入事件，前 10 行）:")
        for event in report.unparsed[:10]:
            location = "%s:%d" % (event.source, event.line_no) \
                if event.source != "<text>" else "line %d" % event.line_no
            output.append("  ? %s %s" % (location, _clip(event.raw, 60)))
        if len(report.unparsed) > 10:
            output.append("  ? …另有 %d 行" % (len(report.unparsed) - 10))

    return "\n".join(output)


def render_json(report: Report, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=indent,
                      default=str)


CSV_COLUMNS = [
    ("task_id", "task_id"),
    ("task_name", "task_name"),
    ("queue", "queue"),
    ("queues", "queues"),
    ("consumers", "consumers"),
    ("attempts", "attempts"),
    ("last_signal", "last_signal"),
    ("status", "status"),
    ("status_label_zh", "status_label"),
    ("business_outcome", "business_outcome"),
    ("will_auto_retry", "will_auto_retry"),
    ("no_followup", "no_followup"),
    ("retry_remaining", "retry_remaining"),
    ("missing_signals", "missing_tokens"),
    ("timeline", "timeline"),
    ("note", "row_note"),
]


def render_csv(report: Report, sort: str = "severity") -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([header for header, _ in CSV_COLUMNS])
    for task in sorted_tasks(report, sort):
        row = []
        for _, attr in CSV_COLUMNS:
            value = getattr(task, attr)
            if callable(value):
                value = value()
            if isinstance(value, (list, tuple)):
                value = ";".join(str(item) for item in value)
            row.append(value if value is not None else "")
        writer.writerow(row)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Live Huey signal recorder (emits the canonical text format)
# ---------------------------------------------------------------------------

def _quote_field(value: Any) -> str:
    text = str(value)
    if text == "" or re.search(r"[\s\"=]", text):
        return json.dumps(text, ensure_ascii=False)
    return text


class TextEventRecorder:
    """Connect to a Huey instance and write canonical text event lines.

    Usage::

        recorder = TextEventRecorder(path="events.log", consumer="worker-1")
        recorder.connect(huey)
        ...  # run tasks / consumers ...
        recorder.close()
    """

    def __init__(self, stream: Optional[io.TextIOBase] = None,
                 path: Optional[str] = None, consumer: str = "consumer-1",
                 queue: Optional[str] = None):
        self.consumer = consumer
        self.queue = queue
        self._exec_counts: Dict[str, int] = {}
        self._file = None
        if path is not None:
            self._file = open(path, "w", encoding="utf-8")
            self.stream: Any = self._file
        elif stream is not None:
            self.stream = stream
        else:
            self.stream = io.StringIO()

    def connect(self, huey: Any) -> "TextEventRecorder":
        if self.queue is None:
            self.queue = getattr(huey, "name", None)
        huey.signal()(self.handle)
        return self

    def handle(self, signal: str, task: Any, *args: Any) -> None:
        self.stream.write(self.format_line(signal, task, *args) + "\n")
        flush = getattr(self.stream, "flush", None)
        if callable(flush):
            try:
                flush()
            except Exception:
                pass

    def format_line(self, signal: str, task: Any, *args: Any,
                    timestamp: Optional[_dt.datetime] = None,
                    consumer: Optional[str] = None) -> str:
        moment = timestamp or _dt.datetime.now(_dt.timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=_dt.timezone.utc)
        task_id = str(getattr(task, "id", "") or "")
        task_name = "%s.%s" % (type(task).__module__, type(task).__name__)
        parts = [
            moment.isoformat(timespec="microseconds"),
            "consumer=%s" % _quote_field(consumer or self.consumer),
            "queue=%s" % _quote_field(self.queue or "default"),
            "task_id=%s" % _quote_field(task_id),
            "task=%s" % _quote_field(task_name),
            "signal=%s" % signal,
        ]
        if signal == SIGNAL_EXECUTING:
            count = self._exec_counts.get(task_id, 0) + 1
            self._exec_counts[task_id] = count
            parts.append("attempt=%d" % count)
        retries = getattr(task, "retries", None)
        if isinstance(retries, int) and not isinstance(retries, bool):
            parts.append("retries=%d" % retries)
        if signal == SIGNAL_ERROR and args:
            parts.append("error=%s" % _quote_field(repr(args[0])))
        return " ".join(parts)

    def getvalue(self) -> str:
        if isinstance(self.stream, io.StringIO):
            return self.stream.getvalue()
        raise AttributeError("recorder is backed by a file/stream, not buffer")

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> "TextEventRecorder":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="huey-event-report",
        description="Assemble Huey consumer signal text events and render "
                    "the retry/follow-up triage report.")
    parser.add_argument("paths", nargs="*",
                        help="event log files or directories "
                             "(.log/.txt/.jsonl); omitted reads stdin")
    parser.add_argument("-f", "--format", choices=("text", "table", "json",
                                                   "csv"),
                        default="text", help="output format (default: text)")
    parser.add_argument("-o", "--output", help="write report to this file "
                                               "instead of stdout")
    parser.add_argument("--sort", choices=("severity", "time", "id"),
                        default="severity", help="table row ordering")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="include per-task signal timelines")
    parser.add_argument("--encoding", default="utf-8",
                        help="input file encoding (default: utf-8)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.paths and sys.stdin.isatty():
        parser.print_help()
        return 0
    try:
        report = load_paths(list(args.paths), encoding=args.encoding)
    except FileNotFoundError as exc:
        print("huey-event-report: no such event path: %s" % exc,
              file=sys.stderr)
        return 2
    except OSError as exc:
        print("huey-event-report: cannot read events: %s" % exc,
              file=sys.stderr)
        return 2

    if args.format == "json":
        output = render_json(report)
    elif args.format == "csv":
        output = render_csv(report, sort=args.sort)
    elif args.format == "table":
        output = render_table(report, sort=args.sort)
    else:
        output = render_text(report, sort=args.sort, verbose=args.verbose)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        sys.stdout.write(output + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
