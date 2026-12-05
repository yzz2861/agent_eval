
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

Savepoint transactions and lock retry
-------------------------------------

.. autoclass:: aiosqlite.transactions.TransactionExecutor
    :members:

.. autoclass:: aiosqlite.transactions.TransactionHandle
    :members:

.. autoclass:: aiosqlite.transactions.TransactionSnapshot
    :members:

.. autoclass:: aiosqlite.transactions.TransactionOutcome
    :members:

.. autoclass:: aiosqlite.transactions.RetryPolicy
    :members:

.. autoclass:: aiosqlite.transactions.VirtualClock
    :members:

.. autoclass:: aiosqlite.transactions.RunStatus
    :members:

.. autoclass:: aiosqlite.transactions.Stage
    :members:

.. autoclass:: aiosqlite.transactions.ConnectionStatus
    :members:

.. autofunction:: aiosqlite.transactions.savepoint

.. autofunction:: aiosqlite.transactions.is_lock_conflict

.. autofunction:: aiosqlite.transactions.aiosqlite_connection_factory

Publish workflow
----------------

.. autoclass:: aiosqlite.publish.PublishService
    :members:

.. autoclass:: aiosqlite.publish.GeneratedPublication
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
