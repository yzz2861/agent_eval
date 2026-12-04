
API Reference
=============

.. module:: aiosqlite

Connection
----------

.. autofunction:: connect

.. autoclass:: Connection
    :special-members: __aenter__, __aexit__, __await__

Cursors
-------

.. autoclass:: aiosqlite.cursor.Cursor
    :special-members: __aiter__, __anext__, __aenter__, __aexit__

Transactional outbox
--------------------

The optional outbox interface writes messages through the same connection and
savepoint as business data, then exposes committed batches to independent
subscribers with durable, idempotent delivery positions.

.. autoclass:: Outbox
    :members:

.. autoclass:: aiosqlite.outbox.OutboxSavepoint
    :members:

.. autoclass:: aiosqlite.outbox.OutboxSubscriber
    :members:

.. autoclass:: aiosqlite.outbox.OutboxBatch
    :members:

.. autoclass:: aiosqlite.outbox.OutboxMessage
    :members:

Errors
------

.. autoexception:: Warning
    :members:

.. autoexception:: Error
    :members:

.. autoexception:: DatabaseError
    :members:

.. autoexception:: IntegrityError
    :members:

.. autoexception:: ProgrammingError
    :members:

.. autoexception:: OperationalError
    :members:

.. autoexception:: NotSupportedError
    :members:

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter
