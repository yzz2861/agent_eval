.. _batch-dispatch-recipe:

Batch Dispatch
==============

Some interfaces, such as a supply-plan reconciliation endpoint, need to
combine metadata produced by several ``on_*`` responders of a single
resource, in a well-defined order. Rather than issuing real HTTP
subrequests, you can dispatch a batch of local requests against the same
:class:`App <falcon.App>`, reusing its routing, middleware pipeline, and
error handlers for every item.

The executor below mirrors :meth:`App.__call__ <falcon.App.__call__>`
closely enough to collect per-item metadata instead of emitting WSGI
responses. Each item is dispatched against a fresh request/response pair
(and therefore a fresh :attr:`req.context <falcon.Request.context>`),
while the parent trace ID is propagated to every child. Routing misses
(404) and business failures are collected independently per item, and
every result reports the real responder suffix, the matched path
parameters, and the middleware methods that participated. If a child
responder starts a streaming response, the executor explicitly does not
take over the stream; it is handed back to the caller untouched.

.. literalinclude:: ../../../examples/recipes/batch_dispatch.py
    :caption: *batch_dispatch.py*
    :language: python

Running the module directly dispatches three local requests (two of them
sharing the ``plan_id`` field name on different paths, plus one that
triggers the app's error handler) and prints one line per item, in input
order:

.. code:: text

    0 GET /supply/plans/P-100 -> 200 OK suffix='' params={'plan_id': 'P-100'} ...
    1 GET /supply/plans/P-200/schedule -> 200 OK suffix='schedule' params={'plan_id': 'P-200'} ...
    2 GET /supply/plans/P-300/audit -> 422 Unprocessable Entity suffix='audit' params={'plan_id': 'P-300'} ...

.. note::
    This recipe reaches into a few ``App`` internals (the prepared
    middleware stacks, responder lookup, and exception handling) because
    Falcon does not currently expose a public single-request dispatch API
    that also preserves routing metadata. Pin your Falcon version and
    verify the recipe when upgrading.
