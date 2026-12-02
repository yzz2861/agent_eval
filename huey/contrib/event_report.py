"""Huey contrib wrapper for the local event assembly/reporting tool.

The implementation lives in huey.event_report; this module re-exports the
public API so the tool is reachable under the conventional huey.contrib
namespace (alongside huey.contrib.stats).
"""

from huey.event_report import (
    AttemptRecord,
    Event,
    MissingSignal,
    Report,
    TaskReport,
    TextEventRecorder,
    assemble,
    build_parser,
    load_paths,
    main,
    parse_event_line,
    parse_text,
    render_csv,
    render_json,
    render_table,
    render_text,
    report_from_text,
    sorted_tasks,
)
from huey.event_report import (
    STATUS_COMPLETED,
    STATUS_COMPLETED_GAP,
    STATUS_FAILED_EXHAUSTED,
    STATUS_QUEUED,
    STATUS_RETRY_PENDING,
    STATUS_RUNNING,
    STATUS_TERMINAL_MISSING,
    STATUS_TERMINATED,
    STATUS_UNKNOWN,
    STATUS_LABELS_ZH,
)

__all__ = [
    "AttemptRecord",
    "Event",
    "MissingSignal",
    "Report",
    "TaskReport",
    "TextEventRecorder",
    "assemble",
    "build_parser",
    "load_paths",
    "main",
    "parse_event_line",
    "parse_text",
    "render_csv",
    "render_json",
    "render_table",
    "render_text",
    "report_from_text",
    "sorted_tasks",
    "STATUS_COMPLETED",
    "STATUS_COMPLETED_GAP",
    "STATUS_FAILED_EXHAUSTED",
    "STATUS_QUEUED",
    "STATUS_RETRY_PENDING",
    "STATUS_RUNNING",
    "STATUS_TERMINAL_MISSING",
    "STATUS_TERMINATED",
    "STATUS_UNKNOWN",
    "STATUS_LABELS_ZH",
]
