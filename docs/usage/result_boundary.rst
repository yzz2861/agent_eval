.. _result_boundary:

Optional result boundary
------------------------

A restricted call can return a generator or another lazy iterator.
Creating that object does not finish the computation: the body runs only when
the host asks for the next value.  If the host releases the execution scope as
soon as the call returns, it has no record that work is still pending and no
way to decide whether the later consumption is still allowed.

``ResultBoundary`` makes that lifecycle explicit without changing the default
behavior.  It is optional; without it, results are returned exactly as before.

.. code-block:: python

    from RestrictedPython import RestrictionCapableEval
    from RestrictedPython import ResultBoundary

    expression = RestrictionCapableEval(
        '(value * value for value in values)')
    boundary = ResultBoundary(host='request-1')

    with boundary.phase('consume'):
        handle = expression.eval(
            {'values': [2, 3, 4]},
            result_boundary=boundary,
        )
        assert handle.take() == 4
        assert handle.take() == 9

The expression is compiled and evaluated by the normal restricted host path.
Only an authorized lazy result is wrapped; an ordinary completed value is
returned unchanged.

Phases and hosts
................

Registration records the phase which owns the result.  Consuming the result is
allowed only while that same phase is the boundary's current phase:

.. code-block:: python

    handle = boundary.register(generator)

    with boundary.phase('first'):
        first_value = boundary.next(handle)

    # The owning phase is no longer current, so this raises
    # ConsumptionPhaseError.
    boundary.next(handle)

Re-entering the same owning phase is allowed, so a host can consume a large
result in chunks.  Nested phases are isolated from each other.

``switch_host()`` finishes the old host's lifecycle.  It closes every pending
lazy result, invalidates the phases created for the old host, and starts a new
ambient phase for the new host.  Old handles cannot be advanced afterwards.

Closing and partial consumption
...............................

``close(handle)`` closes one pending result.  ``close()`` closes all pending
results and the boundary itself.  Closing a generator result runs its
``finally`` block, including when only part of the generator was consumed.
Calling ``close()`` again is harmless.

.. code-block:: python

    handle = boundary.register(generator)
    boundary.next(handle)       # partially consume
    boundary.close(handle)      # generator cleanup runs here

Authorization is type exact
...........................

By default the boundary authorizes generator objects and the ordinary lazy
iterator types produced by builtins such as ``map``, ``filter``, ``zip``,
``enumerate`` and ``iter()``.  The check is
``type(result) is authorized_type``; it is not a duck-typed ``isinstance``
check and it does not call ``iter(result)`` at registration time.

An unregistered result type raises ``UnsupportedResultType`` from
``register()`` without executing its ``__iter__``, ``__next__``, ``__await__``
or other user protocol.  ``register_result()`` is the non-strict variant used
by the host integration: it registers authorized lazy results and passes all
other values through untouched.

Applications which deliberately expose another iterator type can authorize its
exact class and supply the reader and optional closer used for it:

.. code-block:: python

    boundary.register_type(
        MyIterator,
        reader=next,
        closer=MyIterator.close,
    )

Only authorize classes whose reader and closer you trust.

.. note::

    The result boundary manages the lifetime of lazy results.  It is not a
    sandbox and it does not make an arbitrary result type safe.  The generator
    body still consists of restricted bytecode and still relies on the globals,
    builtins and guards configured by the host.
