# Kaitai Struct: runtime library for Python

[![PyPI](https://img.shields.io/pypi/v/kaitaistruct)](https://pypi.org/project/kaitaistruct/)
[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/kaitaistruct)](https://pypi.org/project/kaitaistruct/#:~:text=Programming%20Language)

This library implements Kaitai Struct API for Python.

[Kaitai Struct](https://kaitai.io/) is a declarative language used for
describe various binary data structures, laid out in files or in memory:
i.e. binary file formats, network stream packet formats, etc.

It is similar to [Python's Construct 2.10](https://construct.readthedocs.io/en/latest/)
but it is language-agnostic. The format description is done in YAML-based .ksy
format, which then can be compiled into a wide range of target languages.

Further reading:

* [About Kaitai Struct](https://kaitai.io/)
* [About API implemented in this library](https://doc.kaitai.io/stream_api.html)
* [Python-specific notes](https://doc.kaitai.io/lang_python.html) in KS
  documentation discuss installation and usage of this runtime

## Grouped rotate-left processing

`KaitaiStream.process_rotate_left(data, amount, group_size, byteorder)` rotates
each complete `group_size`-byte group as one value. The optional `byteorder` is
`"big"` (default) or `"little"`, so the same field can be recovered with its
own byte order after the transform.

For input delivered in chunks, `KaitaiStream.process_rotate_left_stream(amount,
group_size, byteorder)` returns a transformer with `feed(chunk)`, `pending_range`
and `finish()`. Complete groups are returned as soon as they are available;
only the incomplete tail (always shorter than one group) is retained between
feeds. An incomplete input or unfinished stream raises `IncompleteGroupError`,
which reports the exact half-open tail range through `tail_start` / `tail_end`
and the missing byte count through `bytes_needed` / `bytes_available`.
