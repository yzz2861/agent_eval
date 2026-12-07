.. _request_asgi:

ASGI Request & Response
=======================

Instances of the :class:`falcon.asgi.Request` and
:class:`falcon.asgi.Response` classes are passed into responders as
the second and third arguments, respectively:

.. code:: python

    import falcon.asgi


    class Resource:

        async def on_get(self, req, resp):
            resp.media = {'message': 'Hello world!'}
            resp.status = 200


    # -- snip --


    app = falcon.asgi.App()
    app.add_route('/', Resource())

Request
-------

.. autoclass:: falcon.asgi.Request
    :members:
    :inherited-members:

.. autoclass:: falcon.asgi.BoundedStream
    :members:

Response
--------

.. autoclass:: falcon.asgi.Response
    :members:
    :inherited-members:
    :exclude-members: add_link

Response Preparation Plan
--------------------------

Use :class:`~falcon.asgi.ResponsePreparationPlan` to attach a legacy-compatible
fallback response and request-scoped cleanup callbacks to an ASGI response.
The plan tracks the real ASGI commit point; Falcon only sends the fallback
when an exception occurs before ``http.response.start`` has been dispatched.
Middleware can call :meth:`falcon.asgi.ResponsePreparationPlan.mark_ready`
when response preparation is complete.

.. autoclass:: falcon.asgi.ResponsePreparationPlan
    :members:

.. autoclass:: falcon.asgi.SSEvent
    :members:
