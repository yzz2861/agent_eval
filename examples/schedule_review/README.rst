Offline schedule review example
===============================

night_shift.json is a bounded review input for the croniter.schedule_review
entry point. It exercises the acceptance cases called out for the night-shift
data handover:

- a cross-midnight task (sh_night_handover fires at 23:00 Asia/Shanghai and
  its 6h maximum runtime ends at 05:00 local the next day, beyond the review
  window end);
- DST fall-back repeated local times (ny_dst_repeat at '30 1 * * *' and
  ny_early_batch at '0 1 * * *' in America/New_York on 2026-11-01, where the
  01:xx wall clock fires twice with different UTC offsets);
- load drops at each instance's real end instant
  (fire_utc + max_runtime computed on the absolute timeline).

Run the JSON report::

    PYTHONPATH=src python -m croniter.schedule_review \
        examples/schedule_review/night_shift.json \
        --output examples/schedule_review/night_shift_report.json

Run the Chinese human-readable report::

    PYTHONPATH=src python -m croniter.schedule_review \
        examples/schedule_review/night_shift.json --format text

Or use the repository-root wrapper::

    python schedule_review.py examples/schedule_review/night_shift.json

Config schema
-------------

Top level:

- window.start / window.end (or top-level start / end): ISO-8601 bounds.
  Naive values are interpreted in timezone.
- timezone: default IANA zone for naive bounds and report rendering;
  per-task zones override trigger interpretation.
- capacity (aliases: max_concurrency, concurrency_limit, max_running,
  limit, machine.capacity): machine concurrency limit; the first instant
  with concurrency greater than capacity is reported. Omit it to get the
  full concurrency curve without an overload verdict.
- as_of (aliases: now, cutoff): cutoff for the still-running section;
  defaults to window.end.
- tasks (aliases: jobs, crons): list of task objects.

Task object:

- id (aliases: task_id): stable task identifier (must be unique).
- cron (aliases: expression, schedule, expr): cron expression fed to
  croniter (5-field or 6-field with seconds).
- max_runtime (aliases: runtime, duration, max_runtime_seconds): agreed
  maximum runtime. Numbers are seconds; strings accept '90m', '1h30m',
  '2 h 15 min', 'PT1H30M'.
- timezone (aliases: tz, zone): IANA zone for the cron wall clock;
  defaults to the top-level zone.
- name: optional human-readable business name.

The JSON report contains first_overload (with the involved raw instances
and which ones started at the overload instant), load_timeline (every
start/end change point with half-open interval semantics), instances
(every raw cron trigger with its original local representation, fold/offset
and absolute start/end), and still_running (each instance active at the
cutoff plus a structured Chinese reason and the overrun duration).
