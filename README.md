# python-cabarchive

Contributors welcome, either adding new functionality or fixing bugs.

Documentation available here: https://python-cabarchive.readthedocs.io/

See also: https://msdn.microsoft.com/en-us/library/bb417343.aspx

## Sequential concatenated CAB streams

A receiving end sometimes gets several independent CABs back-to-back in one
pre-allocated buffer, and the final cabinet may be missing bytes.  The single
archive `CabArchive(buf)` parser only consumes the first cabinet.  Use
`receive_cabinets()` to walk the buffer with a cursor: each complete cabinet
is delivered as an independent `CabArchive` (so identical member names in
different CABs stay in their own namespace), and a short final cabinet is
reported with its one-based archive number and the exact missing byte count.

```python
from cabarchive import receive_cabinets

report = receive_cabinets(input_buffer)  # bytes or bytearray
for delivery in report.deliveries:
    print(delivery.ordinal, delivery.offset, delivery.names)
    content = delivery.archive["shared.bin"].buf

if report.truncation is not None:
    print(report.truncation.ordinal, report.truncation.missing_bytes)
```

`iter_cabinets()` yields the same deliveries and raises
`CabinetTruncatedError` (with `index`/`ordinal`/`missing_bytes`) at the
short cabinet; `CabinetSequenceReader` is the explicit cursor API.
The parser bounds every cabinet through a `memoryview` of the input and fills
large single-member folders in 32 KiB blocks, so a 4 MiB member is not
duplicated in the Python heap.

The exact acceptance scenario (three 4 MiB MSZIP members, same member name,
last cabinet shortened by 127 bytes, traced heap peak at or below 10 MiB) can
be run with:

```sh
python scripts/verify_sequential_cab.py
python -m unittest cabarchive.test_stream
```

# Release Process

These notes are probably only for the maintainer of this module!

    make pkg
    ./env/bin/twine upload dist/*
