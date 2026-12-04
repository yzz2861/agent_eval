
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

User-defined Functions
----------------------

All sqlite3 calls run on the connection single worker thread, so
user-defined functions are registered through the asynchronous
connection API rather than the thread-bound sqlite3.Connection.
Window and aggregate callback objects are constructed and destroyed on
the worker thread.  Replacing a definition while an open cursor is
still reading batches coordinates the swap with SQLite statement
lifetime: the open cursor keeps using the previous version until its
statement finishes, and cursors prepared afterwards use the new
version.

.. automethod:: Connection.create_function

.. automethod:: Connection.create_aggregate

.. automethod:: Connection.create_window_function

.. automethod:: Connection.register_aggregate

.. automethod:: Connection.register_window_function

.. automethod:: Connection.aggregate

.. automethod:: Connection.window_function

.. autoproperty:: Connection.functions

.. autoclass:: aiosqlite.FunctionRegistry
    :members:

.. autoclass:: aiosqlite.FunctionHandle
    :members:

.. autoclass:: aiosqlite.FunctionSpec
    :members:

.. autoexception:: aiosqlite.FunctionInvocationError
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
