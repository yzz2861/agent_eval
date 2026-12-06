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

Streaming Media
~~~~~~~~~~~~~~~

Assign an async iterator to
:attr:`resp.media_stream <falcon.asgi.Response.media_stream>` to serialize and
send each object as soon as it becomes available. Falcon uses the media
handler configured for the response content type, or the default media type
when the content type is not set.

.. code-block:: python

    class ScheduleResource:
        async def on_get(self, req, resp):
            async def results():
                tasks = {
                    index: asyncio.create_task(process_segment(index))
                    for index in range(3)
                }
                pending = set(tasks.values())

                while pending:
                    completed, pending = await asyncio.wait(
                        pending, return_when=asyncio.FIRST_COMPLETED
                    )
                    for task in completed:
                        index = next(
                            position
                            for position, candidate in tasks.items()
                            if candidate is task
                        )
                        try:
                            result = await task
                        except ValueError as ex:
                            yield {'index': index, 'error': str(ex)}
                        else:
                            yield result

            resp.media_stream = results()

Each yielded object retains the application-provided position or identifier,
so clients can decode completed results before slower segments finish. If the
client disconnects or the request task is cancelled, Falcon closes the iterator
to allow cleanup code to cancel still-running child tasks.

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

.. autoclass:: falcon.asgi.SSEvent
    :members:
