.. _event-report:

Local Event Assembly and Reporting
==================================

When a task pipeline (for example course export) fails, the on-call engineer
often receives only loose text event lines exported by several consumers.
Each line corresponds to a real Huey signal (see the Signals document) and
carries the queue source, the emitting consumer and optionally the execution
attempt.

The huey.event_report module assembles those lines into per-task timelines
and renders a triage table that answers:

* which tasks can still be auto-retried (retry_pending);
* which tasks have no further follow-up (completed, retries exhausted,
  revoked, expired, cancelled or interrupted);
* which start (enqueued/executing) or terminal
  (complete/error/...) signal records are missing.

A task whose business completed despite one signal never being recorded is
reported as completed_gap with the exact owed signal named and a success
business outcome; it is never judged as failed. A task that stops at
executing without an end signal is reported as terminal_missing (result
unknown, needs confirmation), not as a failure.

The reader is pure standard library and tolerates key=value records, JSON
Lines, key: value pairs, ISO-8601/epoch timestamps and raw Huey log lines
(including the consumer success line "executed in 0.041s"). Partially
out-of-order input is reassembled by timestamp plus a lifecycle state
machine; file order is never trusted.

Command line
------------

.. code-block:: shell

    python -m huey.event_report path/to/events.log [more.log ...]
    python -m huey.event_report path/to/event-directory -f json
    python -m huey.event_report events/ -f csv --sort time -v
    cat events.log | python -m huey.event_report

After installing Huey the same entry point is available as
huey-event-report. Output formats are text (full report with gap/retry/
follow-up sections), table (aligned table only), json and csv.

Recording real signals
----------------------

TextEventRecorder connects to a Huey instance and writes the canonical text
format from the real signal stream:

.. code-block:: python

    from huey.event_report import TextEventRecorder

    recorder = TextEventRecorder(path="events.log", consumer="worker-1",
                                 queue=huey.name)
    recorder.connect(huey)

Run one recorder per consumer/process and feed all files (or their directory)
to the reporting tool. A worked, deterministic fixture generator lives in
examples/event_report/build_fixtures.py with a Chinese walkthrough in
examples/event_report/README.md.

Python API
----------

.. code-block:: python

    from huey.event_report import load_paths, render_text, render_json

    report = load_paths(["examples/event_report/events"])
    print(render_text(report))
    task = report.get("export-course-geography-006")
    print(task.status, task.business_outcome, task.missing_tokens())

The public objects are Event, MissingSignal, AttemptRecord, TaskReport and
Report; key functions are parse_text, parse_event_line, assemble, load_paths,
render_table, render_text, render_json and render_csv. The same API is
re-exported from huey.contrib.event_report.

API reference
-------------

.. automodule:: huey.event_report
   :members:
   :undoc-members:
