Tracing template value access
=============================

.. module:: jinja2.tracing
   :synopsis: Call-level optional tracing of template value accesses

When a rendered email is missing an expected field such as
``fill_code``, it is often unclear whether the field was handled by a
``default`` filter or the line referencing it was never evaluated
(behind an ``if`` or a short-circuited ``and``/``or``).
Jinja provides an optional, call-level trace that records every value
access with its source location. Tracing is off by default, is scoped to
a single render call, and is delivered through a separate side channel:
rendered output is unchanged and exceptions such as
:class:`~jinja2.StrictUndefined` keep their original type and message.

Quick start
-----------

Pass a :class:`TraceCollector` as the ``tracer=`` keyword argument to any
rendering entry point:

.. code-block:: python

    from jinja2 import Environment, FileSystemLoader, StrictUndefined
    from jinja2.tracing import TraceCollector

    env = Environment(
        loader=FileSystemLoader("templates"),
        undefined=StrictUndefined,
    )
    template = env.get_template("email.html")

    collector = TraceCollector()
    output = template.render(email=email_data, tracer=collector)

    for event in collector.events:
        print(event.seq, event.kind, event.template, event.lineno,
              event.path, event.status)

    print(collector.format_report())

The same keyword is accepted by :meth:`~jinja2.Template.render`,
:meth:`~jinja2.Template.render_async`,
:meth:`~jinja2.Template.generate`,
:meth:`~jinja2.Template.generate_async` and
:meth:`~jinja2.Template.stream`. A tracer may be a
:class:`TraceCollector`, any object with a ``record(event)`` method, or a
plain callable that receives each :class:`TraceEvent`.

Event fields
------------

Each :class:`TraceEvent` contains:

- ``kind``: ``name`` (variable load), ``attr`` (``obj.attr``),
  ``item`` (``obj[key]``) or ``default`` (a decision of the
  built-in ``default`` filter).
- ``path``: a best-effort source-level field path such as
  ``email.fill_code``, ``user['name']`` or ``items[0].name``.
- ``template`` and ``lineno``: the template name and source line of the
  access site. For a macro this is the template that defines the macro,
  even when the macro is imported and called from another template.
- ``status``: ``ok``, ``undefined``, ``missing`` or
  ``error`` for access events; ``applied`` or ``passed`` for
  ``default`` events.
- ``segment``, ``value_type`` and ``value_repr`` describe the accessed
  segment and resolved value; ``detail`` carries the undefined message or
  the recorded error.
- ``parent_seq`` links a ``default`` decision to the access event that
  produced the undefined value it consumed.

Coverage and semantics
---------------------

- Macros: accesses in a macro body are compiled into the macro function
  and report the macro's defining template and line. This includes
  macros defined in the same template and macros imported with
  ``{% import %}`` / ``{% from ... import %}``.
- Includes: accesses in an included template report the included
  template's name and lines, including ``{% include ... with context %}``.
- Loop variables: every iteration emits its own events, so
  ``item.name`` is recorded once per iteration with the corresponding
  value repr, and ``loop.index`` shows the current iteration.
- Default filter: a missing field accessed as
  ``email.fill_code | default('N/A')`` produces an ``attr`` event with
  ``status='undefined'`` followed by a linked ``default`` event with
  ``status='applied'``. This is the evidence that the line was reached and
  the default handled the missing value.
- Boolean short-circuit: ``and``/``or`` use ordinary Python evaluation order
  in the generated code. An operand that is never evaluated simply
  produces no event, so a skipped ``email.fill_code`` behind
  ``flag and ...`` is distinguishable from an access that returned undefined.
- StrictUndefined: the tracing hooks wrap the normal
  :meth:`~jinja2.Environment.getattr` /
  :meth:`~jinja2.Environment.getitem` calls and re-raise any exception
  unchanged. With ``StrictUndefined`` a missing field still raises
  :class:`~jinja2.exceptions.UndefinedError` with its original message and
  Jinja's usual template-line traceback rewriting; the failing access is
  still present as the last trace event.

Isolation and output
--------------------

The tracer is resolved from the active render call via a
``contextvars`` scope and the per-context tracer. A collector passed to one
render never receives events from another render call, even when
templates share a cached imported module or its macros. Trace data is
only delivered to the tracer sink; the rendered string contains no
events or reports. Rendering without ``tracer`` uses a cheap no-op path and
behaves exactly as before.

A runnable worked example with one template that renders half and then
raises and one corrected template lives in
``examples/tracing_email/``. Run it with:

.. code-block:: shell

    python examples/tracing_email/run_trace_demo.py

The script prints the partial output, the original exception, the full
event report for both scenarios and asserts the key observations.

