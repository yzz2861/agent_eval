Short-write Safe Delivery
=========================

The regular writer accepts ordinary binary file-like objects.  For controlled
remote outputs that confirm only a small number of bytes per call or can fail
mid-block, use the streaming delivery helpers below.  They retry confirmed
short writes, keep block-level checkpoints, and verify the persisted prefix
after a sudden failure without rereading the record source.

Example::

    from fastavro.storage import (
        ControlledShortWriteOutput,
        verify_avro_prefix,
        write_resilient_avro,
    )

    sink = ControlledShortWriteOutput(27)
    checkpoint = write_resilient_avro(
        sink,
        schema,
        records,
        sync_marker=b"fixture-avro-001",
        sync_interval=1024,
        max_write_size=27,
    )
    verification = verify_avro_prefix(sink, checkpoint)

When the controlled output raises, the original exception carries an
avro_checkpoint attribute.  Use verify_avro_prefix on the persisted output to
inspect the complete blocks before the partial last block.

.. automodule:: fastavro.storage
   :members:
   :undoc-members:
   :show-inheritance:
