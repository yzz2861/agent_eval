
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

Capability Selector
-------------------

.. autoclass:: aiosqlite.selector.ConnectionSelector
    :members: create, add, define, refresh, lease, acquire, query, query_one, available, close

.. autoclass:: aiosqlite.selector.ConnectionLease
    :members: add_cleanup, execute, fetchall, fetchone, release
    :special-members: __aenter__, __aexit__

.. autoclass:: aiosqlite.selector.Capability

.. autoclass:: aiosqlite.selector.FunctionSpec

.. autoexception:: aiosqlite.selector.CapabilityNotAvailable

.. autoexception:: aiosqlite.selector.SelectorClosed

.. autoexception:: aiosqlite.selector.LeaseTimeout

.. autoexception:: aiosqlite.selector.LeaseCleanupError
