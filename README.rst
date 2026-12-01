aiosqlite\: Sqlite for AsyncIO
==============================

.. image:: https://readthedocs.org/projects/aiosqlite/badge/?version=latest
   :target: https://aiosqlite.omnilib.dev/en/latest/?badge=latest
   :alt: Documentation Status
.. image:: https://img.shields.io/pypi/v/aiosqlite.svg
   :target: https://pypi.org/project/aiosqlite
   :alt: PyPI Release
.. image:: https://img.shields.io/badge/change-log-blue
   :target: https://github.com/omnilib/aiosqlite/blob/master/CHANGELOG.md
   :alt: Changelog
.. image:: https://img.shields.io/pypi/l/aiosqlite.svg
   :target: https://github.com/omnilib/aiosqlite/blob/master/LICENSE
   :alt: MIT Licensed

aiosqlite provides a friendly, async interface to sqlite databases.

It replicates the standard ``sqlite3`` module, but with async versions
of all the standard connection and cursor methods, plus context managers for
automatically closing connections and cursors:

.. code-block:: python

    async with aiosqlite.connect(...) as db:
        await db.execute("INSERT INTO some_table ...")
        await db.commit()

        async with db.execute("SELECT * FROM some_table") as cursor:
            async for row in cursor:
                ...

It can also be used in the traditional, procedural manner:

.. code-block:: python

    db = await aiosqlite.connect(...)
    cursor = await db.execute('SELECT * FROM some_table')
    row = await cursor.fetchone()
    rows = await cursor.fetchall()
    await cursor.close()
    await db.close()

aiosqlite also replicates most of the advanced features of ``sqlite3``:

.. code-block:: python

    async with aiosqlite.connect(...) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute('SELECT * FROM some_table') as cursor:
            async for row in cursor:
                value = row['column']

        await db.execute('INSERT INTO foo some_table')
        assert db.total_changes > 0


Install
-------

aiosqlite is compatible with Python 3.8 and newer.
You can install it from PyPI:

.. code-block:: console

    $ pip install aiosqlite


Details
-------

aiosqlite allows interaction with SQLite databases on the main AsyncIO event
loop without blocking execution of other coroutines while waiting for queries
or data fetches.  It does this by using a single, shared thread per connection.
This thread executes all actions within a shared request queue to prevent
overlapping actions.

Connection objects are proxies to the real connections, contain the shared
execution thread, and provide context managers to handle automatically closing
connections.  Cursors are similarly proxies to the real cursors, and provide
async iterators to query results.


Read sessions
-------------

When several requests belong to one dashboard page and must all see the same
WAL snapshot, use :class:`aiosqlite.ReadSessionPool`.  The application supplies
its own identity in the ``session_id`` field.  Leases with the same identity
share one read-only connection and one open read transaction, so they keep the
same snapshot while a separate writer connection continues committing.

.. code-block:: python

    writer = await aiosqlite.connect("app.db")
    await writer.execute("PRAGMA journal_mode=WAL")

    pool = aiosqlite.ReadSessionPool("app.db", max_connections=2)
    async with pool.session("dashboard-2026-12-02") as session:
        version = await session.fetchall("SELECT version FROM dashboard")

        await writer.execute("UPDATE dashboard SET version = 2")
        await writer.commit()

        # Still the original snapshot.
        again = await session.fetchall("SELECT version FROM dashboard")

    # A new session id gets the next free connection and a fresh snapshot.

With two read connections and one writer, an old session can read version 1
twice on either side of a commit, while a new session pinned afterwards reads
version 2.  Returning the rows themselves (rather than only a connection-local
``PRAGMA data_version``) is what lets the application prove which database
version it received.

Behavior and return values:

- ``session_id`` is a hashable, application-generated identity.  Repeated
  leases with the same id share the snapshot; distinct ids never do.  Each
  handle exposes a ``snapshot_id`` so callers can assert which snapshot they
  received; rows reveal the database version visible inside that snapshot.
  Sharing is scoped to one pool instance (one event loop); separately created
  pools do not exchange snapshots even if they use the same ``session_id``.
- Reads inside one session are **serialized**, not parallel.  Python's
  ``sqlite3`` exposes connections rather than snapshot handles, and a SQLite
  connection cannot run concurrent statements.  Use distinct session ids for
  distinct connections, accepting that they may observe different commits.
  Asking for ``parallel_reads=True`` raises ``ReadSessionUnsupportedError``.
- A connection is not handed to a new session until every lease for the old
  snapshot is released.  Its old read transaction is rolled back first, so the
  next session's ``BEGIN`` pins a new snapshot.
- ``await session.close()`` releases one lease and returns ``None``.  It is
  idempotent; the snapshot closes when the last lease is released.  If the
  close task is cancelled, cleanup still finishes and ``CancelledError`` is
  re-raised.
- If all connections are leased, ``acquire(session_id, timeout=...)`` waits and
  then raises ``ReadSessionCapacityError``; ``try_acquire()`` returns ``None``
  immediately instead.  Cancelling a waiting ``acquire()`` propagates
  ``CancelledError`` and takes no lease.
- Cancelling an in-flight read propagates ``CancelledError``; the statement
  already queued on the connection's worker thread may still finish, but the
  session and its snapshot stay usable.
- ``await pool.close()`` returns ``None``, stops new sessions and closes idle
  connections.  Waiting acquires raise ``ReadSessionClosedError``; already
  leased sessions finish normally and their connections close on release.
- A live lease pins WAL frames.  Keep page-level sessions short-lived and
  release them promptly so checkpointing can advance and the WAL file does not
  grow without bound; the snapshot ends only when its last lease is released.


License
-------

aiosqlite is copyright `Amethyst Reese <https://noswap.com>`_, and licensed under the
MIT license.  I am providing code in this repository to you under an open source
license.  This is my personal repository; the license you receive to my code
is from me and not from my employer. See the `LICENSE`_ file for details.

.. _LICENSE: https://github.com/omnilib/aiosqlite/blob/master/LICENSE
