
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

Connection-local type policies
------------------------------

The module-level ``register_adapter`` and ``register_converter``
functions preserve the standard sqlite3 process-wide registries.  For
concurrent tasks that need different codecs for the same SQLite type name,
create an explicit :class:`TypePolicy` and pass it as the connection
default:

.. code-block:: python

    from dataclasses import dataclass

    import aiosqlite


    @dataclass(frozen=True)
    class Quantity:
        value: float
        unit: str


    def encode_quantity(value: Quantity) -> str:
        return f"{value.value:g} {value.unit}"


    def decode_quantity(value) -> Quantity:
        if isinstance(value, bytes):
            value = value.decode()
        number, unit = value.split(" ", 1)
        return Quantity(float(number), unit)


    numeric_policy = aiosqlite.TypePolicy.for_type(
        "dimension",
        encode=encode_quantity,
        decode=decode_quantity,
        python_types=(Quantity,),
        columns=("reading",),
    )

    text_policy = aiosqlite.TypePolicy.for_type(
        "dimension",
        decode=lambda value: value.decode() if isinstance(value, bytes) else str(value),
        columns=("reading",),
    )

    async with aiosqlite.connect("analysis.db", type_policy=numeric_policy) as db:
        db.row_factory = aiosqlite.Row
        await db.execute(
            "create table observations ("
            "id integer primary key, reading dimension not null)"
        )
        await db.execute(
            "insert into observations (id, reading) values (?, ?)",
            (1, Quantity(12, "m")),
        )
        await db.commit()

        async with db.execute(
            "select reading from observations where id = ?", (1,)
        ) as cursor:
            quantity = (await cursor.fetchone())["reading"]

        async with db.execute(
            "select reading from observations where id = ?",
            (1,),
            type_policy=text_policy,
        ) as cursor:
            raw_dimension = (await cursor.fetchone())["reading"]

A policy supplied to ``execute`` or ``Cursor.execute`` overlays the
connection policy; mappings in the call policy take precedence.  Use
:class:`AdoptionLog` as a policy recorder to record the encoder and decoder
selected for each concrete write or read call.

.. autoclass:: TypePolicy
    :members:

.. autoclass:: AdoptionLog
    :members:

.. autoclass:: AdoptionRecord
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
