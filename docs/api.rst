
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

Read sessions
-------------

.. autoclass:: ReadSessionPool
    :members: acquire, try_acquire, session, close, capacity, active_sessions,
        idle_connections, connection_count

.. autoclass:: ReadSession
    :members: execute, cursor, fetchall, fetchone, execute_fetchall, close,
        session_id, snapshot_id, data_version, opened_at, lease_count, closed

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

.. autoexception:: ReadSessionError
    :members:

.. autoexception:: ReadSessionClosedError
    :members:

.. autoexception:: ReadSessionCapacityError
    :members:

.. autoexception:: ReadSessionUnsupportedError
    :members:

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter
