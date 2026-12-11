Boundary Reading
================

.. currentmodule:: nrrd

An NRRD volume can be stored as one standalone file or as one segment in a longer byte stream. The boundary
contract below applies to uncompressed raw payloads, including the case where six short values are followed by a
two-byte handoff marker.

Physical boundary
-----------------

After the header and its terminating blank line, the declared raw payload contains exactly
product(sizes) times dtype.itemsize bytes after applying the supported lineskip and byteskip fields. The reader
reads that many bytes for a filename, an open binary file object, bytes, bytearray, memoryview, and BytesIO.
Remaining storage bytes are never decoded as additional array values.

The confirmed end offset is the absolute stream position immediately after the declared payload. Bytes from that
offset to the end of the available source are the suffix. A suffix may contain a two-byte handoff marker, padding,
or the beginning of the next object.

Embedded convention
-------------------

Use read_embedded when the NRRD segment is followed by another object in the same stream:

.. code-block:: python

    import nrrd

    result = nrrd.read_embedded('volume-with-handoff.nrrd', index_order='F')

    result.data             # The declared six short values, reshaped according to sizes
    result.data_offset      # First payload byte
    result.end_offset       # Confirmed exclusive end of the declared payload
    result.suffix_offset    # Same as end_offset for the ordinary attached raw layout
    result.suffix_size      # Number of bytes after the segment, measured without reading them
    result.value_boundary   # Expected, complete, partial, and missing numeric boundary counts

For a caller-owned binary stream, the stream remains positioned at end_offset. The caller can read the two-byte
handoff marker and then handle the following object without the embedded reader consuming it:

.. code-block:: python

    with open('concatenated-stream.bin', 'rb') as stream:
        first = nrrd.read_embedded(stream, index_order='F')
        handoff = stream.read(2)
        successor = stream.read()

Pass read_suffix=2 to read only a bounded suffix prefix, or read_suffix=True when the suffix is known to be small
and should be returned as result.suffix.

Strict single-file convention
------------------------------

Use read_strict for a standalone NRRD file where no trailing object is expected:

.. code-block:: python

    try:
        result = nrrd.read_strict('standalone-volume.nrrd')
    except nrrd.NRRDTrailingSuffixError as error:
        result = error.result
        print(result.end_offset, result.suffix_size, result.suffix_preview)

The strict diagnostic reports the suffix offset and length. It reads at most a small preview, 64 bytes by default,
so a 64 MiB file containing a tiny array and a large padding or successor suffix is not read as one whole segment.
Use on_trailing='report' to receive the BoundaryReadResult instead of raising.

The ordinary read entry point uses the same bounded payload selection for paths and memory and keeps its historical
(data, header) return value. Pass strict=True to enable the trailing-suffix check, or return_boundary=True to receive
a third BoundaryReadResult.

Insufficient numeric boundary
-----------------------------

If fewer than the declared payload bytes are present, NRRDTruncatedDataError carries a ValueBoundary with the
expected count, number of complete values, partial trailing bytes, and missing bytes. For example, eleven bytes for
six little-endian short values mean five complete values and one unconfirmed partial byte.

C and Fortran coordinates
-------------------------

For header sizes 3 2 and linear little-endian values 0 through 5, the physical traversal is the NRRD
Fortran-order axis sequence. Reading with index_order='F' returns:

.. code-block:: python

    [[0, 3],
     [1, 4],
     [2, 5]]

Reading the same bytes with index_order='C' returns:

.. code-block:: python

    [[0, 1, 2],
     [3, 4, 5]]

The physical coordinate is preserved because fortran_data[x, y] equals c_data[y, x] for every coordinate.
