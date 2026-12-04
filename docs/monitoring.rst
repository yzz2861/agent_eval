.. _monitoring:

Monitoring
==========

Huey emits :ref:`signals` as it operates, and also can return counts for key
metrics.

Measurements
------------

* :py:meth:`Huey.pending_count`, tasks ready to run and waiting for a worker.
* :py:meth:`Huey.scheduled_count`, tasks scheduled with a future ``eta``.
* :py:meth:`Huey.result_count`, key/value pairs in the result store (results,
  plus revoke flags and locks).

From signals, recorded in the consumer:

* Per-task counts of ``SIGNAL_COMPLETE``, ``SIGNAL_ERROR`` and
  ``SIGNAL_RETRYING``.
* Execution duration, from ``SIGNAL_EXECUTING`` to ``SIGNAL_COMPLETE`` or
  ``SIGNAL_ERROR``, keyed on ``task.id``.

The full list of signals and their ordering is in :ref:`signals`. Signals
fire in the process that runs the task, so the recording handlers must be
registered in a module the consumer imports.

Counters from signals
---------------------

Task stats can be aggregated by ``task.name``:

.. code-block:: python

    from huey.signals import SIGNAL_COMPLETE, SIGNAL_ERROR, SIGNAL_RETRYING

    @huey.signal(SIGNAL_COMPLETE, SIGNAL_ERROR, SIGNAL_RETRYING)
    def count(signal, task, exc=None):
        statsd.incr('huey.%s' % signal, tags={'task': task.name})

See :ref:`recipe-task-metrics` for the complete example on measuring timing.
Queue depth as a health endpoint is in :ref:`recipe-monitoring`.

Handlers run synchronously in the worker, so a metrics client that blocks on
the network stalls the worker with it. Use a UDP client (statsd) or an
in-process registry scraped separately (prometheus).

Task location diagnostics
--------------------------

When an operations page shows a task that has not run, Huey.diagnose_task
performs a read-only inspection of the queue, schedule, result store and
revocation keys for a task id (it also accepts a Huey.Task or Result). The
inspection reuses the same readiness decision as execution
(Huey.ready_to_run) and the same revocation decision (_check_revoked in peek
mode), so the reported restriction matches what the consumer will actually
do:

.. code-block:: python

    diag = huey.diagnose_task(task_id)
    diag.reason        # 'eta', 'retry_backoff', 'revoked', 'ready',
                       # 'completed', 'failed', 'expired' or 'unknown'
    diag.state         # 'pending', 'scheduled', 'revoked', 'finished'
                       # or 'unknown' (also available as diag['status'])
    diag.location      # 'queue', 'schedule' or None
    diag.eta           # scheduled ETA in the huey's clock frame
    diag.due           # whether the ETA is at or before the diagnostic clock
    diag.revoked       # bool; diag.revocation has key/until/once details
    diag.result        # the stored value or Error, read non-destructively
    diag.error         # the stored Error when the result is a failure
    diag.retries       # retry state carried by the located task payload

The returned TaskDiagnostic is both a mapping and an attribute object. Every
read is non-destructive: repeated queries (including queries separated by a
fake-clock advance) never move tasks between the queue and schedule, change
queue length, or consume a revoke_once flag, so the diagnostic cannot alter
the outcome it reports. A task id that is absent from every inspectable
location is reported as state='unknown' with determinable=False instead of
being guessed. The feature works with the in-memory and SQLite storage
backends (and any backend providing the non-destructive item/key reads).

The fine-grained reason values are:

* eta -- the located task has a future eta (for example
  task.schedule(delay=...)) and is waiting for its ETA.
* retry_backoff -- a failed attempt was re-scheduled with retry_delay /
  retry_backoff; the recorded intermediate error result and the serialized
  retry configuration distinguish this from a plain ETA.
* revoked -- an active per-task (r:<id>) or task-class (rt:...) revocation
  would cause the real execution path to skip the task.
* ready -- the task is in the ready queue (or due in the schedule) and is
  waiting for a worker or the scheduler.
* expired -- the task's resolved expiration time has passed.
* completed / failed -- a result is already stored for the task id.
* unknown -- the id cannot be located; it may never have been enqueued, may
  be in flight in a worker, or its result may already have been consumed.

diagnose, task_diagnose, task_diagnostic, task_diagnosis,
get_task_diagnostic, inspect_task, task_status, get_task_status,
task_location, get_task_location and get_task_info are aliases for
Huey.diagnose_task. Pass timestamp= to evaluate the scheduling and
revocation decisions against an explicit clock instead of the current time.

What to alert on
----------------

* ``pending_count`` growing across several samples. Workers are not keeping
  up, or the consumer is down.
* ``SIGNAL_ERROR`` rate, per task. A retrying task emits ``SIGNAL_ERROR``
  on each attempt, so count ``SIGNAL_RETRYING`` separately to tell transient
  from terminal failures.
* No ``SIGNAL_COMPLETE`` for N minutes on a queue that normally has traffic.
  Catches a consumer that is up but stuck.
* Any ``SIGNAL_INTERRUPTED``. Tasks were interrupted due to a hard shutdown
  (:ref:`deployment-signals`).

Logging
-------

The ``-l`` / ``--logfile``, ``-v`` / ``--verbose``, ``-q`` / ``--quiet`` and
``-S`` / ``--simple`` options and attaching your own handler are described in
:ref:`logging`.

The default format is ``[time] LEVEL:logger:worker:message``. For structured
output, attach a JSON formatter to the ``huey`` logger before the consumer
starts:

.. code-block:: python

    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger('huey')
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

``run_huey`` then skips its default handler. ``huey_consumer`` always adds
its own, so every record prints twice. Start the consumer from your own script
with ``huey.create_consumer(...).run()`` instead.

Sentry
------

Report unhandled task exceptions from ``SIGNAL_ERROR``:

.. code-block:: python

    import sentry_sdk
    from huey.signals import SIGNAL_ERROR

    @huey.signal(SIGNAL_ERROR)
    def report(signal, task, exc):
        sentry_sdk.capture_exception(exc)

Tracing
-------

Pass trace contexts as an ordinary task argument, and open a span in the
:py:meth:`~Huey.pre_execute` hook:

.. code-block:: python

    @huey.task()
    def process(order_id, traceparent=None):
        ...

    with tracer.start_as_current_span('enqueue') as span:
        process(order_id, traceparent=format_traceparent(span))

    @huey.pre_execute()
    def start_span(task):
        ctx = extract({'traceparent': task.kwargs.get('traceparent')})
        task.span = tracer.start_span(task.name, context=ctx)

    @huey.post_execute()
    def end_span(task, task_value, exc):
        task.span.end()

Dashboards
----------

:py:func:`enable_stats` records signals to a database and answers questions
like throughput and per-task error rate without a metrics system
(:ref:`task-stats`). The :ref:`Django admin <django-admin-stats>` and
:ref:`Flask-Peewee admin <flask-admin>` render it.
